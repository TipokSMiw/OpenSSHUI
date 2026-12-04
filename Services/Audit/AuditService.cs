using Microsoft.EntityFrameworkCore;
using OpensshUI.Data;
using OpensshUI.Models;
using OpensshUI.Services.Security;

namespace OpensshUI.Services.Audit;

public class AuditService : IAuditService
{
    private readonly IDbContextFactory<AppDbContext> _dbFactory;
    private readonly ILogger<AuditService> _logger;

    public AuditService(IDbContextFactory<AppDbContext> dbFactory, ILogger<AuditService> logger)
    {
        _dbFactory = dbFactory;
        _logger = logger;
    }

    public async Task LogAsync(string action, string details, bool isSuccess = true, string op = "admin", string? clientIp = null)
    {
        try
        {
            var safeAction = SecurityValidator.SanitizeSingleLine(action ?? string.Empty);
            var rawOp = string.IsNullOrWhiteSpace(op) ? "system" : op;
            var canonicalOp = SecurityValidator.ExtractCanonicalUsername(rawOp);
            var safeOp = SecurityValidator.SanitizeSingleLine(string.IsNullOrEmpty(canonicalOp) ? rawOp : canonicalOp);
            var safeClientIp = string.IsNullOrWhiteSpace(clientIp) ? null : SecurityValidator.SanitizeSingleLine(clientIp);
            var safeDetails = SecurityValidator.SanitizeSingleLine(details ?? string.Empty);
            if (safeDetails.Length > 4000)
            {
                safeDetails = safeDetails[..4000];
            }

            await using var db = await _dbFactory.CreateDbContextAsync();
            var log = new AuditLog
            {
                Timestamp = DateTime.UtcNow,
                Action = safeAction,
                Operator = safeOp,
                ClientIp = safeClientIp,
                Details = safeDetails,
                IsSuccess = isSuccess
            };

            db.AuditLogs.Add(log);
            await db.SaveChangesAsync();
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to write audit log for action: {Action}", action);
        }
    }

    public async Task<List<AuditLog>> GetRecentLogsAsync(int count = 50)
    {
        int safeCount = Math.Clamp(count, 1, 500);
        await using var db = await _dbFactory.CreateDbContextAsync();
        return await db.AuditLogs
            .AsNoTracking()
            .OrderByDescending(l => l.Timestamp)
            .Take(safeCount)
            .ToListAsync();
    }

    public async Task<List<AuditLog>> QueryLogsAsync(string? action = null, string? op = null, DateTime? from = null, DateTime? to = null)
    {
        await using var db = await _dbFactory.CreateDbContextAsync();
        var query = db.AuditLogs.AsNoTracking().AsQueryable();

        if (!string.IsNullOrWhiteSpace(action))
        {
            var actionLower = action.Trim().ToLowerInvariant();
            query = query.Where(l => l.Action.ToLower().Contains(actionLower));
        }

        if (!string.IsNullOrWhiteSpace(op))
        {
            var opLower = op.Trim().ToLowerInvariant();
            query = query.Where(l => l.Operator.ToLower().Contains(opLower));
        }

        if (from.HasValue)
            query = query.Where(l => l.Timestamp >= from.Value);

        if (to.HasValue)
            query = query.Where(l => l.Timestamp <= to.Value);

        return await query
            .OrderByDescending(l => l.Timestamp)
            .Take(200)
            .ToListAsync();
    }
}
