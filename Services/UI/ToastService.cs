namespace OpensshUI.Services.UI;

/// <summary>
/// Bounded per-circuit toast notification manager.
/// </summary>
public sealed class ToastService : IToastService
{
    private const int MaxVisibleToasts = 5;
    private readonly List<ToastItem> _toasts = new();
    private readonly object _lock = new();

    /// <inheritdoc />
    public IReadOnlyList<ToastItem> Toasts
    {
        get
        {
            lock (_lock)
            {
                return _toasts.ToArray();
            }
        }
    }

    /// <inheritdoc />
    public event Action? OnChange;

    /// <inheritdoc />
    public void ShowSuccess(string message) => AddToast(message, ToastLevel.Success);

    /// <inheritdoc />
    public void ShowInfo(string message) => AddToast(message, ToastLevel.Info);

    /// <inheritdoc />
    public void ShowWarning(string message) => AddToast(message, ToastLevel.Warning);

    /// <inheritdoc />
    public void ShowError(string message) => AddToast(message, ToastLevel.Danger);

    /// <inheritdoc />
    public void Dismiss(Guid id)
    {
        bool removed;
        lock (_lock)
        {
            removed = _toasts.RemoveAll(t => t.Id == id) > 0;
        }

        if (removed)
        {
            OnChange?.Invoke();
        }
    }

    private void AddToast(string message, ToastLevel level)
    {
        if (string.IsNullOrWhiteSpace(message))
        {
            return;
        }

        lock (_lock)
        {
            if (_toasts.Count >= MaxVisibleToasts)
            {
                _toasts.RemoveAt(0);
            }

            _toasts.Add(new ToastItem(Guid.NewGuid(), message.Trim(), level, DateTime.UtcNow));
        }

        OnChange?.Invoke();
    }
}
