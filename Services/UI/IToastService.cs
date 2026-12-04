namespace OpensshUI.Services.UI;

/// <summary>
/// Severity levels for transient toast notifications.
/// </summary>
public enum ToastLevel
{
    Success,
    Info,
    Warning,
    Danger
}

/// <summary>
/// Immutable toast notification item displayed by <c>UiToastHost</c>.
/// </summary>
public sealed record ToastItem(Guid Id, string Message, ToastLevel Level, DateTime CreatedAt);

/// <summary>
/// Scoped per-circuit toast notification service for non-blocking user feedback.
/// </summary>
public interface IToastService
{
    /// <summary>
    /// Current active toast items ordered oldest to newest.
    /// </summary>
    IReadOnlyList<ToastItem> Toasts { get; }

    /// <summary>
    /// Raised whenever the toast list changes.
    /// </summary>
    event Action? OnChange;

    /// <summary>
    /// Displays a success toast message.
    /// </summary>
    void ShowSuccess(string message);

    /// <summary>
    /// Displays an informational toast message.
    /// </summary>
    void ShowInfo(string message);

    /// <summary>
    /// Displays a warning toast message.
    /// </summary>
    void ShowWarning(string message);

    /// <summary>
    /// Displays an error toast message.
    /// </summary>
    void ShowError(string message);

    /// <summary>
    /// Removes a toast notification by identifier.
    /// </summary>
    void Dismiss(Guid id);
}
