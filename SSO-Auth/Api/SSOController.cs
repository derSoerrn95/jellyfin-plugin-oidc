using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Net.Mime;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Duende.IdentityModel.OidcClient;
using Jellyfin.Data;
using Jellyfin.Database.Implementations.Entities;
using Jellyfin.Database.Implementations.Enums;
using Jellyfin.Plugin.SSO_Auth.Config;
using Jellyfin.Plugin.SSO_Auth.Helpers;
using MediaBrowser.Common.Api;
using MediaBrowser.Controller.Authentication;
using MediaBrowser.Controller.Configuration;
using MediaBrowser.Controller.Library;
using MediaBrowser.Controller.Net;
using MediaBrowser.Controller.Providers;
using MediaBrowser.Controller.Session;
using MediaBrowser.Model.Cryptography;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

namespace Jellyfin.Plugin.SSO_Auth.Api;

/// <summary>
/// The sso api controller.
/// </summary>
[ApiController]
[Route("[controller]")]
public class SSOController : ControllerBase
{
    private readonly IUserManager _userManager;
    private readonly ISessionManager _sessionManager;
    private readonly IAuthorizationContext _authContext;
    private readonly ILogger<SSOController> _logger;
    private readonly ILoggerFactory _loggerFactory;
    private readonly ICryptoProvider _cryptoProvider;
    private readonly IProviderManager _providerManager;
    private readonly IServerConfigurationManager _serverConfigurationManager;
    private readonly IHttpClientFactory _httpClientFactory;
    // Shared by every in-flight login across all requests, so it has to be concurrent:
    // a plain Dictionary throws "Collection was modified" if one request starts a login
    // while another is enumerating, and can corrupt its buckets under a concurrent write.
    private static readonly ConcurrentDictionary<string, TimedAuthorizeState> StateManager = new ConcurrentDictionary<string, TimedAuthorizeState>(StringComparer.Ordinal);

    // Resolved once: reading the assembly's file version hits disk, and the result cannot
    // change for the lifetime of the process.
    private static readonly string PluginUserAgent = BuildUserAgent();

    // Splits a role claim path on any "." not preceded by a "\".
    private static readonly Regex RoleClaimSeparator = new Regex(@"(?<!\\)\.", RegexOptions.Compiled);

    /// <summary>
    /// Initializes a new instance of the <see cref="SSOController"/> class.
    /// </summary>
    /// <param name="logger">Instance of the <see cref="ILogger{SSOController}"/> interface.</param>
    /// <param name="loggerFactory">Instance of the <see cref="ILoggerFactory"/> interface.</param>
    /// <param name="sessionManager">Instance of the <see cref="ISessionManager"/> interface.</param>
    /// <param name="authContext">Instance of the <see cref="IAuthorizationContext"/> interface.</param>
    /// <param name="userManager">Instance of the <see cref="IUserManager"/> interface.</param>
    /// <param name="cryptoProvider">Instance of the <see cref="ICryptoProvider"/> interface.</param>
    /// <param name="providerManager">Instance of the <see cref="IProviderManager"/> interface.</param>
    /// <param name="httpClientFactory">Instance of the <see cref="IHttpClientFactory"/> interface.</param>
    /// <param name="serverConfigurationManager">Instance of the <see cref="IServerConfigurationManager"/> interface.</param>
    public SSOController(
        ILogger<SSOController> logger,
        ILoggerFactory loggerFactory,
        ISessionManager sessionManager,
        IUserManager userManager,
        IAuthorizationContext authContext,
        ICryptoProvider cryptoProvider,
        IProviderManager providerManager,
        IHttpClientFactory httpClientFactory,
        IServerConfigurationManager serverConfigurationManager)
    {
        _sessionManager = sessionManager;
        _userManager = userManager;
        _authContext = authContext;
        _cryptoProvider = cryptoProvider;
        _logger = logger;
        _loggerFactory = loggerFactory;
        _providerManager = providerManager;
        _serverConfigurationManager = serverConfigurationManager;
        _httpClientFactory = httpClientFactory;
        _logger.LogInformation("SSO Controller initialized");
    }

    /// <summary>
    /// The GET endpoint for OpenID provider to callback to. Returns a webpage that parses client data and completes auth.
    /// </summary>
    /// <param name="provider">The ID of the provider which will use the callback information.</param>
    /// <param name="state">The current request state.</param>
    /// <returns>A webpage that will complete the client-side flow.</returns>
    // Actually a GET: https://github.com/IdentityModel/IdentityModel.OidcClient/issues/325
    [HttpGet("OID/r/{provider}")]
    [HttpGet("OID/redirect/{provider}")]
    public async Task<ActionResult> OidCallback(
        [FromRoute] string provider,
        [FromQuery] string state)
    {
        if (!TryGetProviderConfig(provider, out var config))
        {
            return BadRequest("No matching provider found");
        }

        if (config.Enabled)
        {
            if (string.IsNullOrEmpty(state))
            {
                return BadRequest("Missing state");
            }

            if (!StateManager.TryGetValue(state, out var timedState))
            {
                return BadRequest("Invalid or expired state");
            }

            // A state is only ever valid for the provider that issued it. Without this,
            // a state earned at one provider could be redeemed against another, and the
            // second provider's permissions would be applied to the first one's identity.
            if (!string.Equals(timedState.Provider, provider, StringComparison.Ordinal))
            {
                return BadRequest("State was not issued for this provider");
            }

            // Only used to satisfy the client options: the token exchange below reuses the
            // AuthorizeState captured at challenge time, which carries its own RedirectUri.
            var callbackRedirectUri = GetRequestBase(config.SchemeOverride, config.PortOverride) + $"/sso/OID/{(IsNewPathRequest() ? "redirect" : "r")}/" + provider;

            var oidcClient = CreateOidcClient(config, callbackRedirectUri);
            var currentState = timedState.State;
            var result = await oidcClient.ProcessResponseAsync(Request.QueryString.Value, currentState).ConfigureAwait(false);

            if (result.IsError)
            {
                return ReturnError(StatusCodes.Status400BadRequest, $"Error logging in: {result.Error} - {result.ErrorDescription}");
            }

            if (!config.EnableFolderRoles && config.EnabledFolders != null)
            {
                timedState.Folders = new List<string>(config.EnabledFolders);
            }
            else
            {
                timedState.Folders = new List<string>();
            }

            timedState.EnableLiveTv = config.EnableLiveTv;
            timedState.EnableLiveTvManagement = config.EnableLiveTvManagement;

            if (config.AvatarUrlFormat is not null)
            {
                timedState.AvatarURL = result.User.Claims.Aggregate(
                    config.AvatarUrlFormat,
                    (s, claim) => s.Contains($"@{{{claim.Type}}}") ? s.Replace($"@{{{claim.Type}}}", claim.Value) : s);
            }

            var usernameClaim = config.DefaultUsernameClaim?.Trim() ?? "preferred_username";

            // Role processing
            // The regex matches any "." not preceded by a "\": a.b.c will be split into a, b, and c, but a.b\.c will be split into a, b.c (after processing the escaped dots)
            // We have to first process the RoleClaim string. It does not depend on the claim
            // being inspected, so it is resolved once rather than per claim.
            string[] segments = Array.Empty<string>();
            if (!string.IsNullOrEmpty(config.RoleClaim))
            {
                segments = RoleClaimSeparator.Split(config.RoleClaim.Trim());

                // Now we make sure that any escaped "."s ("\.") are replaced with "."
                for (int i = 0; i < segments.Length; i++)
                {
                    segments[i] = segments[i].Replace("\\.", ".", StringComparison.Ordinal);
                }
            }

            // A role policy is picked by its position in the configuration, not by the order
            // the provider lists the roles in, so all of them have to be known first.
            var userRoles = new List<string>();

            foreach (var claim in result.User.Claims)
            {
                // The subject is what the account link is keyed on, so it is captured
                // regardless of which claim supplies the display username.
                if (claim.Type == "sub")
                {
                    timedState.Subject = claim.Value;
                }

                if (claim.Type == usernameClaim)
                {
                    timedState.Username = claim.Value;
                    if (config.Roles == null || config.Roles.Length == 0)
                    {
                        timedState.Valid = true;
                    }
                }

                if (segments.Length > 0)
                {
                    if (claim.Type == segments[0])
                    {
                        List<string> roles;
                        // If we are not using JSON values, just use the raw info from the claim value
                        if (segments.Length == 1)
                        {
                            roles = new List<string> { claim.Value };
                        }
                        else
                        {
                            // We recursively traverse through the JSON data for the roles and parse it
                            var json = JsonConvert.DeserializeObject<IDictionary<string, object>>(claim.Value);
                            if (json is null)
                            {
                                roles = new List<string>();
                            }
                            else
                            {
                                bool missingSegment = false;
                                for (int i = 1; i < segments.Length - 1; i++)
                                {
                                    var segment = segments[i];
                                    if (!json.TryGetValue(segment, out var nextToken) || nextToken is not JObject nextObject)
                                    {
                                        missingSegment = true;
                                        break;
                                    }

                                    json = nextObject.ToObject<IDictionary<string, object>>();
                                    if (json is null)
                                    {
                                        missingSegment = true;
                                        break;
                                    }
                                }

                                if (missingSegment || json is null || !json.TryGetValue(segments[^1], out var rolesToken) || rolesToken is not JArray rolesArray)
                                {
                                    roles = new List<string>();
                                }
                                else
                                {
                                    // The final step is to take the JSON and turn it from a dictionary into a string
                                    roles = rolesArray.ToObject<List<string>>() ?? new List<string>();
                                }
                            }
                        }

                        userRoles.AddRange(roles);

                        foreach (string role in roles)
                        {
                            // Check if allowed to login based on roles
                            if (ContainsRole(config.Roles, role))
                            {
                                timedState.Valid = true;
                            }

                            // Check if admin based on roles
                            if (ContainsRole(config.AdminRoles, role))
                            {
                                timedState.Admin = true;
                            }

                            // Get allowed folders from roles
                            if (config.EnableFolderRoles && config.FolderRoleMapping != null)
                            {
                                foreach (FolderRoleMap folderRoleMap in config.FolderRoleMapping)
                                {
                                    if (folderRoleMap.Folders != null && role.Equals(folderRoleMap.Role?.Trim(), StringComparison.Ordinal))
                                    {
                                        timedState.Folders.AddRange(folderRoleMap.Folders);
                                    }
                                }
                            }

                            if (config.EnableLiveTvRoles)
                            {
                                // Check if allowed Live TV based on roles
                                if (ContainsRole(config.LiveTvRoles, role))
                                {
                                    timedState.EnableLiveTv = true;
                                }

                                // Check if allowed Live TV management based on roles
                                if (ContainsRole(config.LiveTvManagementRoles, role))
                                {
                                    timedState.EnableLiveTvManagement = true;
                                }
                            }
                        }
                    }
                }
            }

            timedState.RolePolicy = FindRolePolicy(config.RolePolicies, userRoles);

            // If the provider doesn't support the preferred username claim, then use the sub claim
            if (!timedState.Valid)
            {
                foreach (var claim in result.User.Claims)
                {
                    if (claim.Type == "sub")
                    {
                        timedState.Username = claim.Value;
                        if (config.Roles == null || config.Roles.Length == 0)
                        {
                            timedState.Valid = true;
                        }
                    }
                }
            }

            // OpenID Connect requires a subject on every response. Without one there is
            // nothing stable to key the account link on, so refuse rather than fall back
            // to the username.
            if (string.IsNullOrEmpty(timedState.Subject))
            {
                _logger.LogError("Provider {Provider} returned no sub claim; cannot identify the account", provider);
                return ReturnError(StatusCodes.Status400BadRequest, "The provider did not return a subject claim.");
            }

            if (string.IsNullOrEmpty(timedState.Username))
            {
                // No username claim came back, or it was empty. The subject is the only
                // thing left to name the account after.
                timedState.Username = timedState.Subject;
            }

            bool isLinking = timedState.IsLinking;

            if (timedState.Valid)
            {
                _logger.LogInformation("Is request linking: {IsLinking}", isLinking);
                return Content(WebResponse.Generator(data: state, provider: provider, baseUrl: GetRequestBase(config.SchemeOverride, config.PortOverride), isLinking: isLinking), MediaTypeNames.Text.Html);
            }
            else
            {
                // Only the claim names at warning level: the values carry the user's email,
                // real name and group memberships, which do not belong in the server log
                // just because someone failed a permission check. The full set is available
                // at debug level for working out why a provider is not matching.
                _logger.LogWarning(
                    "OpenID user {Username} has no matching role claim. Expected any one of: {@ExpectedRoles}. Claims returned: {@ClaimTypes}",
                    timedState.Username,
                    config.Roles,
                    result.User.Claims.Select(claim => claim.Type).Distinct());

                if (_logger.IsEnabled(LogLevel.Debug))
                {
                    _logger.LogDebug(
                        "Claims returned for {Username}: {@Claims}",
                        timedState.Username,
                        result.User.Claims.Select(claim => new { claim.Type, claim.Value }));
                }

                return ReturnError(StatusCodes.Status401Unauthorized, "Error. Check permissions.");
            }
        }

        // If the config doesn't have an active provider matching the requeset, show an error
        return BadRequest("No matching provider found");
    }

    /// <summary>
    /// Initiates the login flow for OpenID. This redirects the user to the auth provider.
    /// </summary>
    /// <param name="provider">The name of the provider.</param>
    /// <param name="isLinking">Whether or not this request is to link accounts (Rather than authenticate).</param>
    /// <returns>An asynchronous result for the authentication.</returns>
    [HttpGet("OID/p/{provider}")]
    [HttpGet("OID/start/{provider}")]
    public async Task<ActionResult> OidChallenge(string provider, [FromQuery] bool isLinking = false)
    {
        Invalidate();
        if (!TryGetProviderConfig(provider, out var config))
        {
            return BadRequest("Provider does not exist");
        }

        if (config.Enabled)
        {
            // Which callback alias this provider answers on is inferred from the alias the
            // login was started through, and remembered for the linking flow, which always
            // starts at the short "/p/" path and so cannot infer it for itself.
            bool newPath = config.NewPath;
            if (!isLinking)
            {
                newPath = IsNewPathRequest();

                // Written through rather than only assigned: this used to mutate the
                // in-memory config object alone, so the choice was lost on restart and
                // linking fell back to "/r/" until someone logged in again. Guarded on a
                // change because this path runs on every single login.
                if (config.NewPath != newPath)
                {
                    config.NewPath = newPath;
                    SSOPlugin.Instance.UpdateConfiguration(SSOPlugin.Instance.Configuration);
                }
            }

            string redirectUri = GetRequestBase(config.SchemeOverride, config.PortOverride) + $"/sso/OID/{(newPath ? "redirect" : "r")}/" + provider;

            var oidcClient = CreateOidcClient(config, redirectUri);
            var state = await oidcClient.PrepareLoginAsync().ConfigureAwait(false);

            if (state.IsError)
            {
                return ReturnError(StatusCodes.Status400BadRequest, $"Error preparing login: {state.Error} - {state.ErrorDescription}");
            }

            // Track whether this is a linking request or not. Set before publishing the
            // state so a concurrent callback can never observe it half-initialised.
            var timedState = new TimedAuthorizeState(state, DateTime.UtcNow)
            {
                IsLinking = isLinking,
                Provider = provider
            };

            if (!StateManager.TryAdd(state.State, timedState))
            {
                return ReturnError(StatusCodes.Status500InternalServerError, "Login state collision, please retry");
            }

            return Redirect(state.StartUrl);
        }

        return BadRequest("Provider does not exist");
    }

    /// <summary>
    /// Adds an OpenID auth configuration. Requires administrator privileges. If the provider already exists, it will be removed and readded.
    /// </summary>
    /// <param name="provider">The name of the provider to add.</param>
    /// <param name="config">The OID configuration (deserialized from a JSON post).</param>
    [Authorize(Policy = Policies.RequiresElevation)]
    [HttpPost("OID/Add/{provider}")]
    public void OidAdd(string provider, [FromBody] OidConfig config)
    {
        var configuration = SSOPlugin.Instance.Configuration;
        configuration.OidConfigs[provider] = config;
        SSOPlugin.Instance.UpdateConfiguration(configuration);
    }

    /// <summary>
    /// Deletes an OpenID provider.
    /// </summary>
    /// <param name="provider">Name of provider to delete.</param>
    [Authorize(Policy = Policies.RequiresElevation)]
    [HttpGet("OID/Del/{provider}")]
    public void OidDel(string provider)
    {
        var configuration = SSOPlugin.Instance.Configuration;
        configuration.OidConfigs.Remove(provider);
        SSOPlugin.Instance.UpdateConfiguration(configuration);
    }

    /// <summary>
    /// Lists the OpenID providers configured. Requires administrator privileges.
    /// </summary>
    /// <returns>The list of OpenID configurations.</returns>
    [Authorize(Policy = Policies.RequiresElevation)]
    [HttpGet("OID/Get")]
    public ActionResult OidProviders()
    {
        return Ok(SSOPlugin.Instance.Configuration.OidConfigs);
    }

    /// <summary>
    /// Lists the OpenID providers names only.
    /// </summary>
    /// <returns>The list of OpenID configurations.</returns>
    [HttpGet("OID/GetNames")]
    public ActionResult OidProviderNames()
    {
        // Anonymous by necessity: a sign-in page has to render its provider buttons before
        // anyone is authenticated. Disabled providers are withheld, since nothing
        // unauthenticated can act on them.
        return Ok(SSOPlugin.Instance.Configuration.OidConfigs
            .Where(provider => provider.Value.Enabled)
            .Select(provider => provider.Key)
            .ToList());
    }

    /// <summary>
    /// This is a debug endpoint to list all running OpenID flows. Requires administrator privileges.
    /// </summary>
    /// <returns>The list of OpenID flows in progress.</returns>
    [Authorize(Policy = Policies.RequiresElevation)]
    [HttpGet("OID/States")]
    public ActionResult OidStates()
    {
        return Ok(StateManager);
    }

    /// <summary>
    /// This endpoint accepts JSON and will authorize the user from the device values passed from the client.
    /// </summary>
    /// <param name="provider">Name of provider to authenticate against.</param>
    /// <param name="response">The data passed to the client to ensure it is the right one.</param>
    /// <returns>JSON for the client to populate information with.</returns>
    [HttpPost("OID/Auth/{provider}")]
    [Consumes(MediaTypeNames.Application.Json)]
    [Produces(MediaTypeNames.Application.Json)]
    public async Task<ActionResult> OidAuth(string provider, [FromBody] AuthResponse response)
    {
        if (!TryGetProviderConfig(provider, out var config))
        {
            return BadRequest("No matching provider found");
        }

        // The state token is the dictionary key, so there is no need to scan every
        // pending login to find it.
        if (config.Enabled
            && response.Data is not null
            && StateManager.TryGetValue(response.Data, out var timedState)
            && string.Equals(timedState.Provider, provider, StringComparison.Ordinal)
            && timedState.Subject is not null
            && timedState.Username is not null
            && timedState.Valid)
        {
            Guid? userId = await CreateCanonicalLinkAndUserIfNotExist(provider, timedState.Subject, timedState.Username).ConfigureAwait(false);

            if (userId is null)
            {
                return Conflict("A Jellyfin account with this username already exists and is not linked to this provider. Link it from the account linking page, or enable username account adoption for this provider.");
            }

            var authenticationResult = await Authenticate(
                userId.Value,
                timedState.Admin,
                config.EnableAuthorization,
                config.EnableAllFolders,
                timedState.Folders.ToArray(),
                timedState.RolePolicy,
                timedState.EnableLiveTv,
                timedState.EnableLiveTvManagement,
                response,
                config.DefaultProvider?.Trim(),
                timedState.AvatarURL)
                .ConfigureAwait(false);
            StateManager.TryRemove(response.Data, out _);
            return Ok(authenticationResult);
        }

        return Problem("Something went wrong");
    }

    /// <summary>
    /// Removes a user from SSO auth and switches it back to another auth provider. Requires administrator privileges.
    /// </summary>
    /// <param name="username">The username to switch to the new provider.</param>
    /// <param name="provider">The new provider to switch to.</param>
    /// <returns>Whether this API endpoint succeeded.</returns>
    [Authorize(Policy = Policies.RequiresElevation)]
    [HttpPost("Unregister/{username}")]
    public async Task<ActionResult> Unregister(string username, [FromBody] string provider)
    {
        User? user = _userManager.GetUserByName(username);

        if (user == null)
        {
            return NotFound("No matching user found");
        }

        user.AuthenticationProviderId = provider;
        await _userManager.UpdateUserAsync(user).ConfigureAwait(false);

        return Ok();
    }

    private static SerializableDictionary<string, Guid> GetCanonicalLinks(string provider)
    {
        if (!TryGetProviderConfig(provider, out var config) || config.CanonicalLinks == null)
        {
            return new SerializableDictionary<string, Guid>();
        }

        return config.CanonicalLinks;
    }

    /// <returns>
    /// The Jellyfin user id for the provider identity, or null if the username is already taken
    /// by a local account this provider is not allowed to adopt.
    /// </returns>
    private async Task<Guid?> CreateCanonicalLinkAndUserIfNotExist(string provider, string subject, string username)
    {
        User? user;

        // Links are keyed on the subject, so a user renaming themselves at the provider
        // keeps their Jellyfin account instead of being handed a new one.
        if (TryGetCanonicalLink(provider, subject, out var userId) && userId != Guid.Empty)
        {
            user = _userManager.GetUserById(userId);
        }
        else if (TryMigrateLegacyLink(provider, subject, username, out userId))
        {
            user = _userManager.GetUserById(userId);
        }
        else if (TryGetProviderConfig(provider, out var providerConfig) && providerConfig.AllowUsernameAccountAdoption)
        {
            // No link found? Let's try and find the user by name instead. Opt-in, because it
            // hands whoever controls the username claim any local account of the same name,
            // administrators included.
            user = _userManager.GetUserByName(username);

            if (user != null)
            {
                _logger.LogWarning(
                    "Adopting existing local account {Username} for a first login on {Provider}; the provider's username claim is authoritative for this provider",
                    username,
                    provider);
            }
        }
        else
        {
            user = null;
        }

        if (user == null)
        {
            if (_userManager.GetUserByName(username) != null)
            {
                // Creating would fail on the duplicate username anyway; report why instead.
                _logger.LogWarning(
                    "Refusing the login for {Username} on {Provider}: a local account of that name exists but is not linked to this provider, and username account adoption is disabled",
                    username,
                    provider);
                return null;
            }

            _logger.LogInformation("SSO user {Username} doesn't exist, creating...", username);
            user = await _userManager.CreateUserAsync(username).ConfigureAwait(false);

            // PATCH: Strip default Jellyfin permissions exactly once on creation
            // Either permissions will be overwritten by provider, or this will let them default to none
            // like the text says it does.
            var policy = _userManager.GetUserDto(user).Policy;
            policy.EnableAllFolders = false;
            policy.EnabledFolders = Array.Empty<Guid>();
            await _userManager.UpdatePolicyAsync(user.Id, policy).ConfigureAwait(false);

            user.AuthenticationProviderId = GetType().FullName!;
            // https://jonathancrozier.com/blog/how-to-generate-a-cryptographically-secure-random-string-in-dot-net-with-c-sharp
            user.Password = _cryptoProvider.CreatePasswordHash(Convert.ToBase64String(RandomNumberGenerator.GetBytes(64))).ToString();

            // Make sure there aren't any trailing existing links
            RemoveCanonicalLink(provider, subject);
        }

        if (!TryGetCanonicalLink(provider, subject, out userId) || userId == Guid.Empty)
        {
            _logger.LogInformation("SSO user link doesn't exist, creating...");
            userId = user.Id;
            CreateCanonicalLink(provider, userId, subject, username);
        }
        else
        {
            // Keep the display name current for the self-service linking page.
            SetCanonicalLinkName(provider, subject, username);
        }

        return userId;
    }

    /// <summary>
    /// Re-keys a link written before links moved from the username claim to the subject.
    /// </summary>
    /// <remarks>
    /// This trusts the username exactly as much as the pre-migration plugin did, and only for
    /// the owner's first login after the upgrade. Deployments that do not trust their provider's
    /// usernames should clear CanonicalLinks and re-link through the self-service page instead.
    /// </remarks>
    private bool TryMigrateLegacyLink(string provider, string subject, string username, out Guid userId)
    {
        userId = Guid.Empty;

        if (string.IsNullOrEmpty(username) || string.Equals(username, subject, StringComparison.Ordinal))
        {
            return false;
        }

        if (!TryGetCanonicalLink(provider, username, out var legacyUserId) || legacyUserId == Guid.Empty)
        {
            return false;
        }

        _logger.LogInformation(
            "Migrating the account link for {Username} on {Provider} from the username claim to the subject",
            username,
            provider);

        var links = GetCanonicalLinks(provider);
        links.Remove(username);
        links[subject] = legacyUserId;
        UpdateCanonicalLinkConfig(links, provider);
        SetCanonicalLinkName(provider, subject, username);

        userId = legacyUserId;
        return true;
    }

    private static bool TryGetCanonicalLink(string provider, string subject, out Guid userId)
    {
        return GetCanonicalLinks(provider).TryGetValue(subject, out userId);
    }

    private static SerializableDictionary<string, string> GetCanonicalLinkNames(string provider)
    {
        if (!TryGetProviderConfig(provider, out var config) || config.CanonicalLinkNames == null)
        {
            return new SerializableDictionary<string, string>();
        }

        return config.CanonicalLinkNames;
    }

    private static void SetCanonicalLinkName(string provider, string subject, string? username)
    {
        if (string.IsNullOrEmpty(username))
        {
            return;
        }

        var names = GetCanonicalLinkNames(provider);
        if (names.TryGetValue(subject, out var existing) && string.Equals(existing, username, StringComparison.Ordinal))
        {
            return;
        }

        names[subject] = username;
        UpdateCanonicalLinkNameConfig(names, provider);
    }

    private static void RemoveCanonicalLink(string provider, string subject)
    {
        var links = GetCanonicalLinks(provider);
        links.Remove(subject);
        UpdateCanonicalLinkConfig(links, provider);

        var names = GetCanonicalLinkNames(provider);
        if (names.Remove(subject))
        {
            UpdateCanonicalLinkNameConfig(names, provider);
        }
    }

    /// <summary>
    /// Create a canonical link for a given user. Must be performed by the user being changed, or admin.
    /// </summary>
    /// <param name="provider">The name of the provider to link to a jellyfin account.</param>
    /// <param name="jellyfinUserId">The user ID within jellyfin to link to the provider.</param>
    /// <param name="authResponse">The client information to authenticate the user with.</param>
    /// <returns>Whether this API endpoint succeeded.</returns>
    [Authorize]
    [HttpPost("OID/Link/{provider}/{jellyfinUserId}")]
    [Consumes(MediaTypeNames.Application.Json)]
    [Produces(MediaTypeNames.Application.Json)]
    public async Task<ActionResult> AddCanonicalLink([FromRoute] string provider, [FromRoute] Guid jellyfinUserId, [FromBody] AuthResponse authResponse)
    {
        if (!await RequestHelpers.AssertCanUpdateUser(_authContext, HttpContext.Request, jellyfinUserId, true).ConfigureAwait(false))
        {
            return StatusCode(StatusCodes.Status403Forbidden, "User is not allowed to link SSO providers.");
        }

        return OidLink(provider, jellyfinUserId, authResponse);
    }

    /// <summary>
    /// Unregisters a given mapping from id within provider to user.
    /// </summary>
    /// <param name="provider">The name of the provider from which the link should be removed.</param>
    /// <param name="jellyfinUserId">The user ID within jellyfin to unlink from the provider.</param>
    /// <param name="subject">The provider subject to unlink.</param>
    /// <returns>Whether this API endpoint succeeded.</returns>
    [Authorize]
    [HttpDelete("OID/Link/{provider}/{jellyfinUserId}/{subject}")]
    [Consumes(MediaTypeNames.Application.Json)]
    [Produces(MediaTypeNames.Application.Json)]
    public async Task<ActionResult> DeleteCanonicalLink([FromRoute] string provider, [FromRoute] Guid jellyfinUserId, [FromRoute] string subject)
    {
        if (!await RequestHelpers.AssertCanUpdateUser(_authContext, HttpContext.Request, jellyfinUserId, true).ConfigureAwait(false))
        {
            return StatusCode(StatusCodes.Status403Forbidden, "Current user is not allowed to unlink SSO providers for user ID.");
        }

        if (!TryGetCanonicalLink(provider, subject, out var linkedId))
        {
            return NotFound("No link is registered for that subject.");
        }

        if (linkedId != jellyfinUserId)
        {
            return StatusCode(StatusCodes.Status409Conflict, "jellyfin UID does not match id registered to that subject.");
        }

        RemoveCanonicalLink(provider, subject);

        return Ok();
    }

    /// <summary>
    /// Gets all the oid links for a user.
    /// </summary>
    /// <param name="jellyfinUserId">The user ID within jellyfin for which to return the links.</param>
    /// <returns>A dictionary of provider : link mappings.</returns>
    [Authorize]
    [HttpGet("oid/links/{jellyfinUserId}")]
    [Produces(MediaTypeNames.Application.Json)]
    public async Task<ActionResult<Dictionary<string, List<OidLinkInfo>>>> GetOidLinksByUser(Guid jellyfinUserId)
    {
        if (!await RequestHelpers.AssertCanUpdateUser(_authContext, HttpContext.Request, jellyfinUserId, true).ConfigureAwait(false))
        {
            return StatusCode(StatusCodes.Status403Forbidden, "Non-admin is not allowed to query other user's mappings.");
        }

        var mappings = new Dictionary<string, List<OidLinkInfo>>();

        foreach (var provider in SSOPlugin.Instance.Configuration.OidConfigs)
        {
            var names = GetCanonicalLinkNames(provider.Key);

            // Materialised rather than left lazy: a deferred query is only evaluated while
            // the response is serialised, by which point the configuration it reads may
            // have been replaced by a concurrent update.
            mappings[provider.Key] = provider.Value.CanonicalLinks
                .Where(link => link.Value == jellyfinUserId)
                .Select(link => new OidLinkInfo
                {
                    Subject = link.Key,
                    DisplayName = names.TryGetValue(link.Key, out var name) ? name : link.Key
                })
                .ToList();
        }

        return mappings;
    }

    /// <summary>
    /// Validate an OIDC link request and create the link if it is valid.
    /// </summary>
    /// <param name="provider">The provider to authenticate against.</param>
    /// <param name="jellyfinUserId">
    ///   The ID of the account to be linked to the provider.
    ///   Must be performed by this user, or an admin.
    /// </param>
    /// <param name="response">The data passed to the client to ensure it is the right one.</param>
    /// <returns>JSON for the client to populate information with.</returns>
    [Consumes(MediaTypeNames.Application.Json)]
    [Produces(MediaTypeNames.Application.Json)]
    private ActionResult OidLink(string provider, Guid jellyfinUserId, AuthResponse response)
    {
        if (!TryGetProviderConfig(provider, out _))
        {
            return BadRequest("No matching provider found");
        }

        if (response.Data is not null
            && StateManager.TryGetValue(response.Data, out var timedState)
            && string.Equals(timedState.Provider, provider, StringComparison.Ordinal)
            && timedState.Subject is not null
            && timedState.Valid)
        {
            return CreateCanonicalLink(provider, jellyfinUserId, timedState.Subject, timedState.Username);
        }

        return Problem("Something went wrong!");
    }

    private ActionResult CreateCanonicalLink(string provider, [FromRoute] Guid jellyfinUserId, string subject, string? displayName)
    {
        if (!TryGetProviderConfig(provider, out _))
        {
            return BadRequest("No matching provider found");
        }

        if (string.IsNullOrEmpty(subject))
        {
            return BadRequest("The provider did not return a subject claim.");
        }

        var links = GetCanonicalLinks(provider);
        links[subject] = jellyfinUserId;
        UpdateCanonicalLinkConfig(links, provider);
        SetCanonicalLinkName(provider, subject, displayName);

        return NoContent();
    }

    private static void UpdateCanonicalLinkConfig(SerializableDictionary<string, Guid> links, string provider)
    {
        var configuration = SSOPlugin.Instance.Configuration;
        configuration.OidConfigs[provider].CanonicalLinks = links;
        SSOPlugin.Instance.UpdateConfiguration(configuration);
    }

    private static void UpdateCanonicalLinkNameConfig(SerializableDictionary<string, string> names, string provider)
    {
        var configuration = SSOPlugin.Instance.Configuration;
        configuration.OidConfigs[provider].CanonicalLinkNames = names;
        SSOPlugin.Instance.UpdateConfiguration(configuration);
    }

    /// <summary>
    /// Authenticates the user with the given information.
    /// </summary>
    /// <param name="userId">The user id of the user to authenticate.</param>
    /// <param name="isAdmin">Determines whether this user is an administrator.</param>
    /// <param name="enableAuthorization">Determines whether RBAC is used for this user.</param>
    /// <param name="enableAllFolders">Determines whether all folders are enabled.</param>
    /// <param name="enabledFolders">Determines which folders should be enabled for this client.</param>
    /// <param name="rolePolicy">The library access that goes with the user's roles, or null to leave it alone.</param>
    /// <param name="enableLiveTv">Determines whether live TV access is allowed for this user.</param>
    /// <param name="enableLiveTvAdmin">Determines whether live TV can be managed by this user.</param>
    /// <param name="authResponse">The client information to authenticate the user with.</param>
    /// <param name="defaultProvider">The default provider of the user to be set after logging in.</param>
    /// <param name="avatarUrl">The new avatar url for the user.</param>
    private async Task<AuthenticationResult> Authenticate(Guid userId, bool isAdmin, bool enableAuthorization, bool enableAllFolders, string[] enabledFolders, RolePolicy? rolePolicy, bool enableLiveTv, bool enableLiveTvAdmin, AuthResponse authResponse, string? defaultProvider, string? avatarUrl)
    {
        User? user = _userManager.GetUserById(userId);

        if (user == null)
        {
            throw new InvalidOperationException($"No Jellyfin user exists for id {userId}");
        }

        // Persist permissions via UpdatePolicyAsync rather than SetPermission + UpdateUserAsync:
        // on Jellyfin 10.11 the latter does not save the Permissions table (jellyfin/jellyfin#16298).
        // UpdatePolicyAsync loads the user tracked and uses dbContext.Update(user), persisting the
        // whole entity graph. Seed from the current policy so only the fields we manage change.
        var policy = _userManager.GetUserDto(user).Policy;

        if (enableAuthorization)
        {
            policy.IsAdministrator = isAdmin;
            policy.EnableAllFolders = enableAllFolders;
            if (!enableAllFolders)
            {
                policy.EnabledFolders = ParseFolderIds(enabledFolders);
            }
        }

        // Written in the same save as the folders, so a restricted user never has the library
        // without the tag filter that goes with it.
        if (rolePolicy is not null)
        {
            policy.EnableAllFolders = rolePolicy.EnableAllFolders;
            policy.EnabledFolders = ParseFolderIds(rolePolicy.Folders);
            policy.AllowedTags = rolePolicy.AllowedTags?.ToArray() ?? Array.Empty<string>();
        }

        policy.EnableLiveTvAccess = enableLiveTv;
        policy.EnableLiveTvManagement = enableLiveTvAdmin;

        await _userManager.UpdatePolicyAsync(userId, policy).ConfigureAwait(false);

        // UpdatePolicyAsync saved through its own DbContext, so the `user` handle loaded above is
        // now stale (its row-version no longer matches). Re-fetch before any further UpdateUserAsync,
        // otherwise the next save throws DbUpdateConcurrencyException ("0 rows affected").
        user = _userManager.GetUserById(userId)
               ?? throw new InvalidOperationException($"Jellyfin user {userId} disappeared while authenticating");

        if (avatarUrl is not null)
        {
            try
            {
                using var client = CreateHttpClient();

                using var avatarResponse = await client.GetAsync(avatarUrl).ConfigureAwait(false);

                if (!avatarResponse.Content.Headers.TryGetValues("content-type", out var contentTypeList))
                {
                    throw new Exception("Cannot get Content-Type of image : " + avatarUrl);
                }

                var contentType = contentTypeList.First();
                if (!contentType.StartsWith("image", StringComparison.OrdinalIgnoreCase))
                {
                    throw new Exception("Content type of avatar URL is not an image, got :  " + contentType);
                }

                var extension = contentType.Split("/").Last();
                using var stream = await avatarResponse.Content.ReadAsStreamAsync().ConfigureAwait(false);

                var userDataPath =
                    Path.Combine(
                        _serverConfigurationManager.ApplicationPaths.UserConfigurationDirectoryPath,
                        user.Username);
                if (user.ProfileImage is not null)
                {
                    await _userManager.ClearProfileImageAsync(user).ConfigureAwait(false);
                }

                user.ProfileImage = new ImageInfo(Path.Combine(userDataPath, "profile" + extension));

                await _providerManager.SaveImage(stream, contentType, user.ProfileImage.Path)
                    .ConfigureAwait(false);
            }
            catch (Exception e)
            {
                _logger.LogError(e, "Failed to set the profile image from {AvatarUrl}", avatarUrl);
            }
        }

        // Fold the default provider into the same save: the profile image assignment above
        // and this both dirty the same entity, and two round trips are two chances to hit a
        // concurrency conflict.
        if (!string.IsNullOrEmpty(defaultProvider))
        {
            user.AuthenticationProviderId = defaultProvider;
            _logger.LogInformation("Set default login provider to {DefaultProvider}", defaultProvider);
        }

        await _userManager.UpdateUserAsync(user).ConfigureAwait(false);

        var authRequest = new AuthenticationRequest();
        authRequest.UserId = user.Id;
        authRequest.Username = user.Username;
        authRequest.App = authResponse.AppName;
        authRequest.AppVersion = authResponse.AppVersion;
        authRequest.DeviceId = authResponse.DeviceID;
        authRequest.DeviceName = authResponse.DeviceName;
        _logger.LogInformation("Auth request created...");

        return await _sessionManager.AuthenticateDirect(authRequest).ConfigureAwait(false);
    }

    private OidcClient CreateOidcClient(OidConfig config, string redirectUri)
    {
        var endpoint = config.OidEndpoint?.Trim() ?? string.Empty;
        var options = new OidcClientOptions
        {
            Authority = endpoint,
            ClientId = config.OidClientId?.Trim(),
            ClientSecret = config.OidSecret?.Trim(),
            RedirectUri = redirectUri,
            Scope = string.Join(" ", (config.OidScopes ?? Array.Empty<string>()).Prepend("openid profile")),
            DisablePushedAuthorization = config.DisablePushedAuthorization,
            LoggerFactory = _loggerFactory,
            LoadProfile = !config.DoNotLoadProfile,
            HttpClientFactory = o => CreateHttpClient()
        };

        options.Policy.Discovery.AdditionalEndpointBaseAddresses.Add(new Uri(endpoint).GetLeftPart(UriPartial.Authority));
        options.Policy.Discovery.ValidateEndpoints = !config.DoNotValidateEndpoints; // For Google and other providers with different endpoints
        options.Policy.Discovery.RequireHttps = !config.DisableHttps;
        options.Policy.Discovery.ValidateIssuerName = !config.DoNotValidateIssuerName;

        WarnAboutRelaxedDiscovery(config);

        return new OidcClient(options);
    }

    /// <summary>
    /// Whether this request arrived on the descriptive "/start/" alias rather than "/p/".
    /// </summary>
    private bool IsNewPathRequest()
    {
        return Request.Path.Value?.Contains("/start/", StringComparison.InvariantCultureIgnoreCase) == true;
    }

    /// <summary>
    /// Picks the first configured policy whose role the user holds.
    /// </summary>
    private static RolePolicy? FindRolePolicy(List<RolePolicy>? policies, List<string> userRoles)
    {
        return policies?.FirstOrDefault(policy =>
            !string.IsNullOrWhiteSpace(policy.Role) && userRoles.Contains(policy.Role.Trim(), StringComparer.Ordinal));
    }

    /// <summary>
    /// Folder IDs arrive as strings; UserPolicy needs Guids. Unparseable entries grant nothing.
    /// </summary>
    private static Guid[] ParseFolderIds(IEnumerable<string>? folderIds)
    {
        var folderGuids = new List<Guid>();
        foreach (var folderId in folderIds ?? Enumerable.Empty<string>())
        {
            if (Guid.TryParse(folderId, out var folderGuid))
            {
                folderGuids.Add(folderGuid);
            }
        }

        return folderGuids.ToArray();
    }

    private static bool ContainsRole(string[]? configuredRoles, string role)
    {
        return configuredRoles != null && Array.IndexOf(configuredRoles, role) >= 0;
    }

    /// <summary>
    /// Logs the discovery trust checks a provider has switched off.
    /// </summary>
    /// <remarks>
    /// Each of these exists for a real provider quirk, but they weaken how far the discovery
    /// document can be trusted, and nothing else in the plugin surfaces that they are set.
    /// </remarks>
    private void WarnAboutRelaxedDiscovery(OidConfig config)
    {
        if (config.DisableHttps)
        {
            _logger.LogWarning("HTTPS is not required for OpenID discovery on {Endpoint}; the discovery document and tokens may travel in the clear", config.OidEndpoint?.Trim());
        }

        if (config.DoNotValidateIssuerName)
        {
            _logger.LogWarning("Issuer name validation is disabled for {Endpoint}; the discovery document is no longer checked against the configured issuer", config.OidEndpoint?.Trim());
        }

        if (config.DoNotValidateEndpoints)
        {
            _logger.LogWarning("Endpoint validation is disabled for {Endpoint}; the provider may advertise endpoints on unrelated hosts", config.OidEndpoint?.Trim());
        }
    }

    private static bool TryGetProviderConfig(string provider, [NotNullWhen(true)] out OidConfig? config)
    {
        return SSOPlugin.Instance.Configuration.OidConfigs.TryGetValue(provider, out config);
    }

    private static string BuildUserAgent()
    {
        var assembly = Assembly.GetExecutingAssembly();
        var version = FileVersionInfo.GetVersionInfo(assembly.Location).FileVersion;
        return $"Jellyfin-Plugin-OIDC-Auth +{version} (https://github.com/derSoerrn95/jellyfin-plugin-oidc)";
    }

    private HttpClient CreateHttpClient()
    {
        var client = _httpClientFactory.CreateClient();
        client.DefaultRequestHeaders.UserAgent.ParseAdd(PluginUserAgent);
        return client;
    }

    private static void Invalidate()
    {
        // UTC throughout: DateTime.Now would expire every pending login an hour early
        // (or an hour late) across a daylight saving transition.
        var cutoff = DateTime.UtcNow.AddMinutes(-1);
        foreach (var kvp in StateManager)
        {
            if (kvp.Value.Created < cutoff)
            {
                StateManager.TryRemove(kvp.Key, out _);
            }
        }
    }

    private string GetRequestBase(string? schemeOverride = null, int? portOverride = null)
    {
        int requestPort;

        if (portOverride != null)
        {
            requestPort = portOverride.Value;
        }
        else
        {
            requestPort = Request.Host.Port ?? -1;
        }

        if ((requestPort == 80 && string.Equals(Request.Scheme, "http", StringComparison.OrdinalIgnoreCase)) || (requestPort == 443 && string.Equals(Request.Scheme, "https", StringComparison.OrdinalIgnoreCase)))
        {
            requestPort = -1;
        }

        if (schemeOverride != "http" && schemeOverride != "https")
        {
            schemeOverride = null;
        }

        return new UriBuilder
        {
            Scheme = schemeOverride ?? Request.Scheme,
            Host = Request.Host.Host,
            Port = requestPort,
            Path = Request.PathBase
        }.ToString().TrimEnd('/');
    }

    private ContentResult ReturnError(int code, string message)
    {
        var errorResult = new ContentResult();
        errorResult.Content = message;
        errorResult.ContentType = MediaTypeNames.Text.Plain;
        errorResult.StatusCode = code;
        return errorResult;
    }
}

/// <summary>
/// The data the client should pass back to the API.
/// </summary>
public class AuthResponse
{
    /// <summary>
    /// Gets or sets the device ID of the client.
    /// </summary>
    public string? DeviceID { get; set; }

    /// <summary>
    /// Gets or sets the device name of the client.
    /// </summary>
    public string? DeviceName { get; set; }

    /// <summary>
    /// Gets or sets the app name of the client.
    /// </summary>
    public string? AppName { get; set; }

    /// <summary>
    /// Gets or sets the app version of the client.
    /// </summary>
    public string? AppVersion { get; set; }

    /// <summary>
    /// Gets or sets the auth data of the client (for authorizing the response).
    /// </summary>
    public string? Data { get; set; }
}

/// <summary>
/// One provider identity linked to a Jellyfin account.
/// </summary>
public class OidLinkInfo
{
    /// <summary>
    /// Gets or sets the provider's subject claim, which identifies the link.
    /// </summary>
    public string? Subject { get; set; }

    /// <summary>
    /// Gets or sets the last known username for the subject, for display only.
    /// </summary>
    public string? DisplayName { get; set; }
}

/// <summary>
/// A manager for OpenID to manage the state of the clients.
/// </summary>
public class TimedAuthorizeState
{
    /// <summary>
    /// Initializes a new instance of the <see cref="TimedAuthorizeState"/> class.
    /// </summary>
    /// <param name="state">The AuthorizeState to time.</param>
    /// <param name="created">When this state was created.</param>
    public TimedAuthorizeState(AuthorizeState state, DateTime created)
    {
        State = state;
        Created = created;
        Valid = false;
        Admin = false;
        IsLinking = false;
        EnableLiveTv = false;
        EnableLiveTvManagement = false;
        AvatarURL = null;
        Folders = new List<string>();
    }

    /// <summary>
    /// Gets or sets the Authorization State of the client.
    /// </summary>
    public AuthorizeState State { get; set; }

    /// <summary>
    /// Gets or sets when this object was created to time it out.
    /// </summary>
    public DateTime Created { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether the user is valid.
    /// </summary>
    public bool Valid { get; set; }

    /// <summary>
    /// Gets or sets the user tied to the state.
    /// </summary>
    public string? Username { get; set; }

    /// <summary>
    /// Gets or sets the provider's subject claim for the user tied to the state.
    /// </summary>
    public string? Subject { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether the user is an administrator.
    /// </summary>
    public bool Admin { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether the state is
    /// tied to a linking flow (instead of a login flow).
    /// </summary>
    public bool IsLinking { get; set; }

    /// <summary>
    /// Gets or sets the name of the provider this state was issued for.
    /// </summary>
    public string? Provider { get; set; }

    /// <summary>
    /// Gets or sets the folders the user is allowed access to.
    /// </summary>
    public List<string> Folders { get; set; } = new List<string>();

    /// <summary>
    /// Gets or sets the library access that goes with the user's roles, if any is configured.
    /// </summary>
    public RolePolicy? RolePolicy { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether the user is allowed to view live TV.
    /// </summary>
    public bool EnableLiveTv { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether the user is allowed to manage live TV.
    /// </summary>
    public bool EnableLiveTvManagement { get; set; }

    /// <summary>
    /// Gets or sets the user avatar url.
    /// </summary>
    public string? AvatarURL { get; set; }
}
