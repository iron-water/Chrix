// SPDX-License-Identifier: GPL-2.0-or-later
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Shapes;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using Avalonia.Platform;

namespace Chrix.Ui;

internal enum BadgeTone { Neutral, Success, Warning, Danger, Info, Accent }

/// <summary>Fluent 2 reusable UI primitives: Cards, SettingsCards, KPI tiles, Pills, InfoBars, Sparklines.</summary>
internal static class Fluent2Controls
{
    static Bitmap? cachedLogo;

    public static Image CreateLogo(double size = 28)
    {
        try
        {
            cachedLogo ??= new Bitmap(AssetLoader.Open(new Uri("avares://Chrix.Ui/Assets/chrix-icon.png")));
            return new Image { Source = cachedLogo, Width = size, Height = size, Stretch = Stretch.UniformToFill };
        }
        catch
        {
            return new Image { Width = size, Height = size };
        }
    }

    public static Border CreateLogoBadge(double size = 32)
    {
        var border = new Border
        {
            Width = size,
            Height = size,
            CornerRadius = Fluent2Tokens.RadiusCard,
            ClipToBounds = true,
            Child = CreateLogo(size)
        };
        border.Bind(Border.BorderBrushProperty, border.GetResourceObservable("F2BorderBrush"));
        border.BorderThickness = new Thickness(1);
        return border;
    }

    public static Border Card(Control content, Thickness? padding = null, bool alt = false)
    {
        var border = new Border
        {
            CornerRadius = Fluent2Tokens.RadiusCard,
            BorderThickness = new Thickness(1),
            Padding = padding ?? new Thickness(16),
            Child = content,
            BoxShadow = alt ? default : Fluent2Tokens.CardShadow(subtle: true)
        };
        border.Bind(Border.BackgroundProperty, border.GetResourceObservable(alt ? "F2CardAltBrush" : "F2CardBrush"));
        border.Bind(Border.BorderBrushProperty, border.GetResourceObservable("F2BorderBrush"));
        return border;
    }

    public static Border HeroCard(Control content, Thickness? padding = null)
    {
        var border = new Border
        {
            CornerRadius = Fluent2Tokens.RadiusHero,
            BorderThickness = new Thickness(1),
            Padding = padding ?? new Thickness(20),
            Child = content,
            BoxShadow = Fluent2Tokens.CardShadow(subtle: false)
        };
        border.Bind(Border.BackgroundProperty, border.GetResourceObservable("F2CardBrush"));
        border.Bind(Border.BorderBrushProperty, border.GetResourceObservable("F2BorderStrongBrush"));
        return border;
    }

    public static Border SettingsCard(string iconPath, TextBlock title, TextBlock? subtitle, Control rightSlot, Control? extraBelow = null)
    {
        var icon = Fluent2Icons.Icon(iconPath, 18, "F2TextSecondaryBrush");
        var textStack = new StackPanel { Spacing = 2, VerticalAlignment = VerticalAlignment.Center };
        title.FontSize = 14;
        title.FontWeight = FontWeight.SemiBold;
        title.Bind(TextBlock.ForegroundProperty, title.GetResourceObservable("F2TextPrimaryBrush"));
        textStack.Children.Add(title);
        if (subtitle != null)
        {
            subtitle.FontSize = 12;
            subtitle.TextWrapping = TextWrapping.Wrap;
            subtitle.Bind(TextBlock.ForegroundProperty, subtitle.GetResourceObservable("F2TextSecondaryBrush"));
            textStack.Children.Add(subtitle);
        }

        var row = new Grid
        {
            ColumnDefinitions = new ColumnDefinitions("Auto,*,Auto"),
            ColumnSpacing = 14,
            MinHeight = 36
        };
        row.Children.Add(icon);
        Grid.SetColumn(textStack, 1);
        row.Children.Add(textStack);
        rightSlot.VerticalAlignment = VerticalAlignment.Center;
        Grid.SetColumn(rightSlot, 2);
        row.Children.Add(rightSlot);

        Control body = extraBelow == null
            ? row
            : new StackPanel { Spacing = 12, Children = { row, Separator(), extraBelow } };
        return Card(body, new Thickness(18, 14));
    }

    public static Border Separator()
    {
        var sep = new Border { Height = 1, HorizontalAlignment = HorizontalAlignment.Stretch };
        sep.Bind(Border.BackgroundProperty, sep.GetResourceObservable("F2DividerBrush"));
        return sep;
    }

    public static Border SectionHeader(TextBlock title, Control? trailing = null)
    {
        title.FontSize = 15;
        title.FontWeight = FontWeight.SemiBold;
        title.VerticalAlignment = VerticalAlignment.Center;
        title.Bind(TextBlock.ForegroundProperty, title.GetResourceObservable("F2TextPrimaryBrush"));
        var grid = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), Margin = new Thickness(0, 6, 0, 2) };
        grid.Children.Add(title);
        if (trailing != null)
        {
            Grid.SetColumn(trailing, 1);
            grid.Children.Add(trailing);
        }
        return new Border { Child = grid };
    }

    public static (Border Root, TextBlock Value, TextBlock Hint) KpiTile(string iconPath, TextBlock label, string initialValue, string initialHint = "")
    {
        var icon = Fluent2Icons.Icon(iconPath, 16, "F2AccentBrush");
        label.FontSize = 12;
        label.FontWeight = FontWeight.Medium;
        label.Bind(TextBlock.ForegroundProperty, label.GetResourceObservable("F2TextSecondaryBrush"));
        var head = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6, Children = { icon, label } };
        var value = new TextBlock
        {
            Text = initialValue,
            FontSize = 24,
            FontWeight = FontWeight.SemiBold,
            FontFamily = new FontFamily(Fluent2Tokens.FontDisplay)
        };
        value.Bind(TextBlock.ForegroundProperty, value.GetResourceObservable("F2TextPrimaryBrush"));
        var hint = new TextBlock
        {
            Text = initialHint,
            FontSize = 11.5,
            TextTrimming = TextTrimming.CharacterEllipsis
        };
        hint.Bind(TextBlock.ForegroundProperty, hint.GetResourceObservable("F2TextTertiaryBrush"));
        var root = Card(new StackPanel { Spacing = 4, Children = { head, value, hint } }, new Thickness(16, 12));
        return (root, value, hint);
    }

    public static (Border Root, Ellipse Dot, TextBlock Label) StatusPill(string text, BadgeTone tone = BadgeTone.Neutral, string? labelName = null)
    {
        var dot = new Ellipse { Width = 7, Height = 7, VerticalAlignment = VerticalAlignment.Center };
        var label = new TextBlock { Text = text, Name = labelName, FontSize = 12, FontWeight = FontWeight.Medium, VerticalAlignment = VerticalAlignment.Center };
        var pill = new Border
        {
            CornerRadius = Fluent2Tokens.RadiusPill,
            Padding = new Thickness(9, 4),
            VerticalAlignment = VerticalAlignment.Center,
            Child = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6, Children = { dot, label } }
        };
        ApplyBadgeTone(pill, dot, label, tone);
        return (pill, dot, label);
    }

    public static void ApplyBadgeTone(Border pill, Ellipse? dot, TextBlock label, BadgeTone tone)
    {
        (string fg, string bg) = tone switch
        {
            BadgeTone.Success => ("F2SuccessBrush", "F2SuccessBgBrush"),
            BadgeTone.Warning => ("F2WarningBrush", "F2WarningBgBrush"),
            BadgeTone.Danger => ("F2DangerBrush", "F2DangerBgBrush"),
            BadgeTone.Info => ("F2InfoBrush", "F2InfoBgBrush"),
            BadgeTone.Accent => ("F2AccentBrush", "F2AccentSubtleBrush"),
            _ => ("F2TextSecondaryBrush", "F2NeutralBgBrush")
        };
        pill.Bind(Border.BackgroundProperty, pill.GetResourceObservable(bg));
        dot?.Bind(Shape.FillProperty, dot.GetResourceObservable(fg));
        label.Bind(TextBlock.ForegroundProperty, label.GetResourceObservable(fg));
    }

    public static Border InfoBar(string iconPath, TextBlock text, BadgeTone tone = BadgeTone.Info, Control? trailing = null)
    {
        var icon = Fluent2Icons.Icon(iconPath, 16, tone switch
        {
            BadgeTone.Success => "F2SuccessBrush",
            BadgeTone.Warning => "F2WarningBrush",
            BadgeTone.Danger => "F2DangerBrush",
            _ => "F2InfoBrush"
        });
        text.FontSize = 12.5;
        text.TextWrapping = TextWrapping.Wrap;
        text.VerticalAlignment = VerticalAlignment.Center;
        text.Bind(TextBlock.ForegroundProperty, text.GetResourceObservable("F2TextPrimaryBrush"));
        var grid = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*,Auto"), ColumnSpacing = 10 };
        grid.Children.Add(icon);
        Grid.SetColumn(text, 1);
        grid.Children.Add(text);
        if (trailing != null)
        {
            Grid.SetColumn(trailing, 2);
            grid.Children.Add(trailing);
        }
        var bar = new Border
        {
            CornerRadius = Fluent2Tokens.RadiusCard,
            BorderThickness = new Thickness(1),
            Padding = new Thickness(12, 9),
            Child = grid
        };
        bar.Bind(Border.BackgroundProperty, bar.GetResourceObservable(tone switch
        {
            BadgeTone.Success => "F2SuccessBgBrush",
            BadgeTone.Warning => "F2WarningBgBrush",
            BadgeTone.Danger => "F2DangerBgBrush",
            _ => "F2InfoBgBrush"
        }));
        bar.Bind(Border.BorderBrushProperty, bar.GetResourceObservable("F2BorderBrush"));
        return bar;
    }

    public static void SetInfoBarTone(Border bar, BadgeTone tone) =>
        bar.Bind(Border.BackgroundProperty, bar.GetResourceObservable(tone switch
        {
            BadgeTone.Success => "F2SuccessBgBrush",
            BadgeTone.Warning => "F2WarningBgBrush",
            BadgeTone.Danger => "F2DangerBgBrush",
            _ => "F2InfoBgBrush"
        }));

    public static Border EmptyState(string iconPath, TextBlock heading, TextBlock description, Control? action = null)
    {
        var icon = Fluent2Icons.Icon(iconPath, 34, "F2TextTertiaryBrush");
        heading.FontSize = 16;
        heading.FontWeight = FontWeight.SemiBold;
        heading.HorizontalAlignment = HorizontalAlignment.Center;
        heading.Bind(TextBlock.ForegroundProperty, heading.GetResourceObservable("F2TextPrimaryBrush"));
        description.FontSize = 12.5;
        description.TextWrapping = TextWrapping.Wrap;
        description.TextAlignment = TextAlignment.Center;
        description.MaxWidth = 380;
        description.HorizontalAlignment = HorizontalAlignment.Center;
        description.Bind(TextBlock.ForegroundProperty, description.GetResourceObservable("F2TextSecondaryBrush"));
        var stack = new StackPanel
        {
            Spacing = 8,
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(16, 28)
        };
        stack.Children.AddRange([icon, heading, description]);
        if (action != null)
        {
            action.HorizontalAlignment = HorizontalAlignment.Center;
            action.Margin = new Thickness(0, 6, 0, 0);
            stack.Children.Add(action);
        }
        return Card(stack, new Thickness(20), alt: true);
    }

    public static void StylePrimaryButton(Button btn)
    {
        btn.Classes.Add("accent");
        btn.CornerRadius = Fluent2Tokens.RadiusButton;
        btn.Padding = new Thickness(14, 7);
        btn.FontWeight = FontWeight.Medium;
        btn.Bind(Button.BackgroundProperty, btn.GetResourceObservable("F2AccentBrush"));
        btn.Bind(Button.ForegroundProperty, btn.GetResourceObservable("F2AccentTextBrush"));
    }

    public static void StyleSubtleButton(Button btn)
    {
        btn.CornerRadius = Fluent2Tokens.RadiusButton;
        btn.Padding = new Thickness(12, 7);
        btn.BorderThickness = new Thickness(1);
        btn.Bind(Button.BackgroundProperty, btn.GetResourceObservable("F2CardBrush"));
        btn.Bind(Button.BorderBrushProperty, btn.GetResourceObservable("F2BorderStrongBrush"));
        btn.Bind(Button.ForegroundProperty, btn.GetResourceObservable("F2TextPrimaryBrush"));
    }

    public static void StyleDangerButton(Button btn)
    {
        btn.CornerRadius = Fluent2Tokens.RadiusButton;
        btn.Padding = new Thickness(12, 7);
        btn.BorderThickness = new Thickness(1);
        btn.Bind(Button.BackgroundProperty, btn.GetResourceObservable("F2DangerBgBrush"));
        btn.Bind(Button.BorderBrushProperty, btn.GetResourceObservable("F2DangerBrush"));
        btn.Bind(Button.ForegroundProperty, btn.GetResourceObservable("F2DangerBrush"));
    }

    public static Button ButtonWithIcon(Button btn, string iconPath, string label, bool accent = false)
    {
        var icon = Fluent2Icons.Icon(iconPath, 14, accent ? "F2AccentTextBrush" : "F2TextPrimaryBrush");
        var text = new TextBlock { Text = label, VerticalAlignment = VerticalAlignment.Center };
        btn.Content = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 7, Children = { icon, text } };
        return btn;
    }

    public static Border Chip(string text, BadgeTone tone = BadgeTone.Neutral)
    {
        var label = new TextBlock { Text = text, FontSize = 11.5, FontWeight = FontWeight.Medium };
        var b = new Border { CornerRadius = Fluent2Tokens.RadiusControl, Padding = new Thickness(8, 3), Child = label };
        ApplyBadgeTone(b, null, label, tone);
        return b;
    }

    /// <summary>Compact vector sparkline for live telemetry charts.</summary>
    public sealed class MiniSparkline : Control
    {
        readonly List<double> samples = [];
        public int MaxSamples { get; set; } = 36;
        public string StrokeKey { get; set; } = "F2AccentBrush";

        public MiniSparkline() { Height = 52; MinWidth = 140; }

        public void Push(double value)
        {
            if (double.IsNaN(value) || double.IsInfinity(value)) return;
            samples.Add(Math.Max(0, value));
            while (samples.Count > MaxSamples) samples.RemoveAt(0);
            InvalidateVisual();
        }

        public void Clear()
        {
            samples.Clear();
            InvalidateVisual();
        }

        public override void Render(DrawingContext context)
        {
            base.Render(context);
            var w = Bounds.Width;
            var h = Bounds.Height;
            if (w <= 4 || h <= 4) return;
            var strokeBrush = this.TryFindResource(StrokeKey, ActualThemeVariant, out var res) && res is IBrush b
                ? b : Fluent2Tokens.Fallback(StrokeKey);
            var bgBrush = this.TryFindResource("F2SubtleBrush", ActualThemeVariant, out var br) && br is IBrush bg
                ? bg : Fluent2Tokens.Fallback("F2SubtleBrush");

            // Subtle baseline grid lines
            var gridPen = new Pen(bgBrush, 1);
            context.DrawLine(gridPen, new Point(0, h * 0.5), new Point(w, h * 0.5));
            context.DrawLine(gridPen, new Point(0, h - 1), new Point(w, h - 1));

            if (samples.Count == 0) return;
            double max = Math.Max(samples.Max(), 1e-6);
            double min = 0;
            double span = Math.Max(max - min, 1e-6);
            int n = samples.Count;
            double stepX = n == 1 ? w : w / (n - 1);

            var line = new StreamGeometry();
            var fill = new StreamGeometry();
            using (var lc = line.Open())
            using (var fc = fill.Open())
            {
                Point first = new(0, h - 4 - ((samples[0] - min) / span) * (h - 10));
                lc.BeginFigure(first, isFilled: false);
                fc.BeginFigure(new Point(0, h - 1), isFilled: true);
                fc.LineTo(first);
                for (int i = 1; i < n; i++)
                {
                    var pt = new Point(i * stepX, h - 4 - ((samples[i] - min) / span) * (h - 10));
                    lc.LineTo(pt);
                    fc.LineTo(pt);
                }
                if (n == 1)
                {
                    var end = new Point(w, first.Y);
                    lc.LineTo(end);
                    fc.LineTo(end);
                }
                fc.LineTo(new Point(n == 1 ? w : (n - 1) * stepX, h - 1));
                fc.EndFigure(isClosed: true);
                lc.EndFigure(isClosed: false);
            }

            if (strokeBrush is ISolidColorBrush solid)
            {
                var c = solid.Color;
                context.DrawGeometry(new SolidColorBrush(Color.FromArgb(0x28, c.R, c.G, c.B)), null, fill);
            }
            context.DrawGeometry(null, new Pen(strokeBrush, 1.8, lineCap: PenLineCap.Round, lineJoin: PenLineJoin.Round), line);
        }
    }
}
