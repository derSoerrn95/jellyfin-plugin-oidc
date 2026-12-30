using Jellyfin.Plugin.SSO_Auth.Tests.Fixtures;
using Jellyfin.Plugin.SSO_Auth.Tests.Helpers;
using Xunit;

namespace Jellyfin.Plugin.SSO_Auth.Tests.Tests;

/// <summary>
/// Covers rolePolicies: library access and allowed tags by role, on a provider that otherwise
/// leaves permissions alone (enableAuthorization=false). The dex-rolepolicies provider exempts
/// jellyfin-exempt (all libraries) and limits jellyfin-limited to "Movies" tagged "kids".
/// Every account is used by one test only, so no DB reset is needed.
/// </summary>
[Collection("Jellyfin")]
public class OidcRolePolicyTests
{
    private const string RolePolicyProvider = "dex-rolepolicies";

    private readonly JellyfinFixture _fixture;

    public OidcRolePolicyTests(JellyfinFixture fixture)
    {
        _fixture = fixture;
    }

    [Fact]
    public async Task MatchingRole_IsWrittenOnEveryLogin()
    {
        using var jf = new JellyfinClient(_fixture.JellyfinBaseUrl, _fixture.Config);
        await jf.AuthenticateAdminAsync();
        var movies = (await jf.GetMediaFoldersAsync()).Single(f => f.Name == "Movies").Id;

        var userId = await LoginAsync("limiteduser@test.local");
        await AssertLimitedAsync();

        await jf.SetFolderPolicyAsync(userId, new UserFolderPolicy(true, [], []));
        await LoginAsync("limiteduser@test.local");
        await AssertLimitedAsync();

        async Task AssertLimitedAsync()
        {
            var policy = await jf.GetFolderPolicyAsync(userId);
            Assert.False(policy.EnableAllFolders);
            Assert.Equal([movies], policy.EnabledFolders);
            Assert.Equal(["kids"], policy.AllowedTags);
        }
    }

    [Fact]
    public async Task SeveralMatchingRoles_FirstConfiguredPolicyWins()
    {
        using var jf = new JellyfinClient(_fixture.JellyfinBaseUrl, _fixture.Config);
        await jf.AuthenticateAdminAsync();

        var userId = await LoginAsync("exemptuser@test.local");

        var policy = await jf.GetFolderPolicyAsync(userId);
        Assert.True(policy.EnableAllFolders);
        Assert.Empty(policy.AllowedTags);
    }

    [Fact]
    public async Task NoMatchingRole_LeavesAccessSetByHandAlone()
    {
        using var jf = new JellyfinClient(_fixture.JellyfinBaseUrl, _fixture.Config);
        await jf.AuthenticateAdminAsync();
        var movies = (await jf.GetMediaFoldersAsync()).Single(f => f.Name == "Movies").Id;

        var userId = await LoginAsync("manualuser@test.local");
        var created = await jf.GetFolderPolicyAsync(userId);
        Assert.False(created.EnableAllFolders);
        Assert.Empty(created.EnabledFolders);

        await jf.SetFolderPolicyAsync(userId, new UserFolderPolicy(false, [movies], ["by-hand"]));
        await LoginAsync("manualuser@test.local");

        var policy = await jf.GetFolderPolicyAsync(userId);
        Assert.False(policy.EnableAllFolders);
        Assert.Equal([movies], policy.EnabledFolders);
        Assert.Equal(["by-hand"], policy.AllowedTags);
    }

    private async Task<Guid> LoginAsync(string email)
    {
        var result = await new OidcFlow(_fixture.JellyfinBaseUrl, RolePolicyProvider).LoginAsync(email, "password");
        Assert.True(result.Succeeded, $"Login denied: {result.DeniedBody}");
        Assert.NotNull(result.User);
        return Guid.Parse(result.User!.Id);
    }
}
