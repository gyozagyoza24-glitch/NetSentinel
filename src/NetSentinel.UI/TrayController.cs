using System.ComponentModel;
using System.Drawing;
using System.Windows;
using Forms = System.Windows.Forms;

namespace NetSentinel.UI;

public sealed class TrayController : IDisposable
{
    private readonly Window _window;
    private readonly Forms.NotifyIcon _icon;
    private bool _exitRequested;
    public TrayController(Window window)
    {
        _window = window;
        var menu = new Forms.ContextMenuStrip();
        menu.Items.Add("Afficher NetSentinel", null, (_, _) => ShowWindow());
        menu.Items.Add("Quitter", null, (_, _) => Exit());
        _icon = new Forms.NotifyIcon { Icon = SystemIcons.Application, Text = "NetSentinel – surveillance active", ContextMenuStrip = menu, Visible = true };
        _icon.DoubleClick += (_, _) => ShowWindow();
        _window.StateChanged += OnStateChanged;
        _window.Closing += OnClosing;
    }
    private void OnStateChanged(object? sender, EventArgs e) { if (_window.WindowState == WindowState.Minimized) HideWindow(); }
    private void OnClosing(object? sender, CancelEventArgs e) { if (_exitRequested) return; e.Cancel = true; HideWindow(); }
    private void HideWindow() { _window.Hide(); _icon.ShowBalloonTip(1500, "NetSentinel", "La surveillance continue en arrière-plan.", Forms.ToolTipIcon.Info); }
    private void ShowWindow() { _window.Show(); _window.WindowState = WindowState.Normal; _window.Activate(); }
    private void Exit() { _exitRequested = true; _icon.Visible = false; _window.Close(); }
    public void Dispose() { _icon.Visible = false; _icon.Dispose(); }
}
