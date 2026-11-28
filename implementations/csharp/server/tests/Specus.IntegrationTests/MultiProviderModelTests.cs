using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Specus.Server.Data;
using Specus.Server.Data.Entities;
using Specus.Server.Data.Migrations;

namespace Specus.IntegrationTests;

/// <summary>
/// Offline (no live database) validation that the shared <see cref="SpecusDbContext"/> model maps
/// cleanly onto every supported provider and that each provider's generated migrations still match
/// the model. Catches schema drift and provider-specific mapping breakage in CI without needing
/// Docker/Testcontainers.
/// </summary>
public sealed class MultiProviderModelTests
{
    private static readonly string[] ExpectedTables =
    {
        "product_metrics_switch",
        "product_metrics_onboarding_progress",
        "product_metrics_onboarding_daily",
        "product_metrics_transfer_daily",
        "specus_client_account",
        "client_owner_transfer_audit",
        "specus_connection_record",
        "specus_mapping",
        "http_route_mapping",
        "client_download_link",
        "specus_management_user_email",
        "specus_management_registration_challenge",
        "peer_mesh_acl",
        "specus_traffic_usage",
        "specus_connection_stat",
        "management_workbench_item",
    };

    public static TheoryData<string> Providers => new() { "sqlite", "postgres", "mysql" };

    [Theory]
    [MemberData(nameof(Providers))]
    public void SqliteLockRecoveryDoesNotReplaceOtherProvidersHistoryServices(string provider)
    {
        using var context = CreateContext(provider);
        var history = context.GetService<IHistoryRepository>();
        if (provider == "sqlite") Assert.IsType<SpecusSqliteHistoryRepository>(history);
        else Assert.IsNotType<SpecusSqliteHistoryRepository>(history);
    }

    [Theory]
    [MemberData(nameof(Providers))]
    public void GeneratesCreateScriptWithAllTables(string provider)
    {
        using var context = CreateContext(provider);

        var script = context.Database.GenerateCreateScript();

        Assert.False(string.IsNullOrWhiteSpace(script), $"empty DDL for provider '{provider}'");
        foreach (var table in ExpectedTables)
        {
            Assert.Contains(table, script, StringComparison.Ordinal);
        }
        Assert.Contains("direction", script, StringComparison.Ordinal);
        Assert.Contains("OUTBOUND", script, StringComparison.Ordinal);
    }

    [Theory]
    [MemberData(nameof(Providers))]
    public void HasNoPendingModelChanges(string provider)
    {
        using var context = CreateContext(provider);

        // Fails if OnModelCreating drifted from the committed migration snapshot for this provider —
        // i.e. someone changed the model but forgot to add a migration.
        Assert.False(context.Database.HasPendingModelChanges(),
            $"model differs from the committed migrations for provider '{provider}'");
    }

    [Theory]
    [MemberData(nameof(Providers))]
    public void OwnershipAuditDowngradeRefusesBeforeGeneratingAnyDestructiveOperations(string provider)
    {
        using var context = CreateContext(provider);
        var migrations = context.GetService<IMigrationsAssembly>();
        var audit = Assert.Single(migrations.Migrations, m => m.Key.EndsWith("_AddClientOwnerTransferAudit", StringComparison.Ordinal));
        var migration = migrations.CreateMigration(audit.Value, context.Database.ProviderName!);
        var error = Assert.Throws<NotSupportedException>(() => migration.DownOperations);
        Assert.Contains("audit history", error.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(nameof(HttpTrafficExchange.RequestHeaders), 8192)]
    [InlineData(nameof(HttpTrafficExchange.ResponseHeaders), 8192)]
    [InlineData(nameof(HttpTrafficExchange.RequestPreviewHex), 4096)]
    [InlineData(nameof(HttpTrafficExchange.ResponsePreviewHex), 4096)]
    public void MySqlWideTrafficFieldsAreOffRowWithoutReducingCaptureLimits(string field, int limit)
    {
        foreach (var provider in new[] { "sqlite", "postgres", "mysql" })
        {
            using var context = CreateContext(provider);
            var property = context.Model.FindEntityType(typeof(HttpTrafficExchange))!.FindProperty(field)!;
            Assert.Equal(limit, property.GetMaxLength());
            if (provider == "mysql") Assert.Equal("longtext", property.GetColumnType());
        }
    }

    private static SpecusDbContext CreateContext(string provider)
    {
        // Throwaway connection strings — GenerateCreateScript/HasPendingModelChanges never connect.
        var builder = new DbContextOptionsBuilder<SpecusDbContext>();
        switch (provider)
        {
            case "sqlite":
                builder.UseSqlite("Data Source=:memory:",
                    o => o.MigrationsAssembly("Specus.Server.Data"));
                break;
            case "postgres":
                builder.UseNpgsql("Host=localhost;Database=specus;Username=postgres;Password=postgres",
                    o => o.MigrationsAssembly("Specus.Server.Data.Postgres"));
                break;
            case "mysql":
                builder.UseMySQL("server=localhost;database=specus;user=root;password=root",
                    o => o.MigrationsAssembly("Specus.Server.Data.MySql"));
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(provider), provider, "unknown provider");
        }

        return new SpecusDbContext(builder.Options);
    }
}
