// SPDX-License-Identifier: GPL-2.0-or-later
using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;
using Avalonia.Styling;

namespace Chrix.Ui;

public enum ChrixUiLanguage { Auto, English, Chinese }
public enum ChrixThemeMode { System, Light, Dark }

/// <summary>Process-wide non-sensitive UI preferences (never stores secrets, machine records or logs).</summary>
public static class ChrixUiPreferences
{
    static ChrixUiLanguage language = ChrixUiLanguage.Auto;
    static ChrixThemeMode theme = ChrixThemeMode.System;

    public static event Action? LanguageChanged;
    public static event Action? ThemeChanged;

    public static ChrixUiLanguage Language
    {
        get => language;
        set
        {
            if (language == value) return;
            language = value;
            LanguageChanged?.Invoke();
        }
    }

    public static bool IsChinese => language switch
    {
        ChrixUiLanguage.Chinese => true,
        ChrixUiLanguage.English => false,
        _ => CultureInfo.CurrentUICulture.Name.StartsWith("zh", StringComparison.OrdinalIgnoreCase)
    };

    public static ChrixThemeMode Theme
    {
        get => theme;
        set
        {
            if (theme == value) return;
            theme = value;
            Fluent2Tokens.ApplyTheme(value);
            ThemeChanged?.Invoke();
        }
    }

    public static void SetLanguageSilent(ChrixUiLanguage value) => language = value;
    public static void SetThemeSilent(ChrixThemeMode value) => theme = value;
}

/// <summary>Windows 11 Fluent 2 semantic palette, typography, radii, and elevation tokens.</summary>
public static class Fluent2Tokens
{
    public const string FontUi = "Segoe UI Variable Text, Microsoft YaHei UI, Inter, Segoe UI, sans-serif";
    public const string FontDisplay = "Segoe UI Variable Display, Microsoft YaHei UI, Inter, Segoe UI, sans-serif";
    public const string FontMono = "Cascadia Mono, JetBrains Mono, Consolas, monospace";

    public static readonly CornerRadius RadiusControl = new(4);
    public static readonly CornerRadius RadiusButton = new(6);
    public static readonly CornerRadius RadiusCard = new(8);
    public static readonly CornerRadius RadiusHero = new(12);
    public static readonly CornerRadius RadiusPill = new(999);

    public static ThemeVariant ResolveVariant(ChrixThemeMode mode) => mode switch
    {
        ChrixThemeMode.Light => ThemeVariant.Light,
        ChrixThemeMode.Dark => ThemeVariant.Dark,
        _ => Application.Current?.PlatformSettings?.GetColorValues().ThemeVariant switch
        {
            Avalonia.Platform.PlatformThemeVariant.Light => ThemeVariant.Light,
            _ => ThemeVariant.Dark
        }
    };

    public static void ApplyTheme(ChrixThemeMode mode)
    {
        if (Application.Current is not { } app) return;
        app.RequestedThemeVariant = mode switch
        {
            ChrixThemeMode.Light => ThemeVariant.Light,
            ChrixThemeMode.Dark => ThemeVariant.Dark,
            _ => ThemeVariant.Default
        };
        Install(app.Resources);
    }

    public static void Install(IResourceDictionary resources)
    {
        // Avoid duplicating theme dictionaries on repeated calls.
        var light = BuildLight();
        var dark = BuildDark();
        resources.ThemeDictionaries[ThemeVariant.Light] = light;
        resources.ThemeDictionaries[ThemeVariant.Dark] = dark;
        resources["ContentControlThemeFontFamily"] = new FontFamily(FontUi);
        resources["ControlCornerRadius"] = RadiusButton;
        resources["OverlayCornerRadius"] = RadiusCard;
    }

    public static void InstallScoped(Control target, ChrixThemeMode mode)
    {
        bool dark = ResolveVariant(mode) == ThemeVariant.Dark;
        var dict = dark ? BuildDark() : BuildLight();
        foreach (var pair in dict) target.Resources[pair.Key] = pair.Value;
    }

    static ResourceDictionary BuildLight() => new()
    {
        ["F2CanvasBrush"] = Brush("#F3F3F3"),
        ["F2SidebarBrush"] = Brush("#EAEAEA"),
        ["F2SidebarGlassBrush"] = Brush("#D9EAEAEA"),
        ["F2CardBrush"] = Brush("#FFFFFF"),
        ["F2CardAltBrush"] = Brush("#F9F9F9"),
        ["F2SubtleBrush"] = Brush("#0F000000"),
        ["F2HoverBrush"] = Brush("#14000000"),
        ["F2PressedBrush"] = Brush("#1F000000"),
        ["F2SelectedNavBrush"] = Brush("#12000000"),
        ["F2BorderBrush"] = Brush("#14000000"),
        ["F2BorderStrongBrush"] = Brush("#26000000"),
        ["F2DividerBrush"] = Brush("#14000000"),
        ["F2InputBrush"] = Brush("#FFFFFFFF"),
        ["F2InputBorderBrush"] = Brush("#33000000"),
        ["F2TextPrimaryBrush"] = Brush("#E4000000"),
        ["F2TextSecondaryBrush"] = Brush("#9E000000"),
        ["F2TextTertiaryBrush"] = Brush("#70000000"),
        ["F2AccentBrush"] = Brush("#005FB8"),
        ["F2AccentHoverBrush"] = Brush("#196EC0"),
        ["F2AccentPressedBrush"] = Brush("#004C94"),
        ["F2AccentTextBrush"] = Brush("#FFFFFF"),
        ["F2AccentSubtleBrush"] = Brush("#14005FB8"),
        ["F2SuccessBrush"] = Brush("#0F7B0F"),
        ["F2SuccessBgBrush"] = Brush("#180F7B0F"),
        ["F2WarningBrush"] = Brush("#9D5D00"),
        ["F2WarningBgBrush"] = Brush("#209D5D00"),
        ["F2DangerBrush"] = Brush("#C42B1C"),
        ["F2DangerBgBrush"] = Brush("#18C42B1C"),
        ["F2InfoBrush"] = Brush("#005FB8"),
        ["F2InfoBgBrush"] = Brush("#14005FB8"),
        ["F2NeutralBgBrush"] = Brush("#14000000"),
        ["F2TerminalBgBrush"] = Brush("#181A1F"),
        ["F2TerminalFgBrush"] = Brush("#E6EDF3"),
        ["F2TerminalBorderBrush"] = Brush("#33000000"),
        ["F2ShadowColor"] = Color.Parse("#1F000000"),
        ["F2HeroStartBrush"] = Brush("#EAF3FC"),
        ["F2HeroEndBrush"] = Brush("#F7FAFD"),
    };

    static ResourceDictionary BuildDark() => new()
    {
        ["F2CanvasBrush"] = Brush("#1C1C1C"),
        ["F2SidebarBrush"] = Brush("#161616"),
        ["F2SidebarGlassBrush"] = Brush("#CC141414"),
        ["F2CardBrush"] = Brush("#262626"),
        ["F2CardAltBrush"] = Brush("#202020"),
        ["F2SubtleBrush"] = Brush("#12FFFFFF"),
        ["F2HoverBrush"] = Brush("#18FFFFFF"),
        ["F2PressedBrush"] = Brush("#0FFFFFFF"),
        ["F2SelectedNavBrush"] = Brush("#17FFFFFF"),
        ["F2BorderBrush"] = Brush("#14FFFFFF"),
        ["F2BorderStrongBrush"] = Brush("#24FFFFFF"),
        ["F2DividerBrush"] = Brush("#14FFFFFF"),
        ["F2InputBrush"] = Brush("#10FFFFFF"),
        ["F2InputBorderBrush"] = Brush("#28FFFFFF"),
        ["F2TextPrimaryBrush"] = Brush("#FFFFFF"),
        ["F2TextSecondaryBrush"] = Brush("#C5C5C5"),
        ["F2TextTertiaryBrush"] = Brush("#8E8E8E"),
        ["F2AccentBrush"] = Brush("#4CC2FF"),
        ["F2AccentHoverBrush"] = Brush("#66CCFF"),
        ["F2AccentPressedBrush"] = Brush("#33B0F0"),
        ["F2AccentTextBrush"] = Brush("#001A2C"),
        ["F2AccentSubtleBrush"] = Brush("#204CC2FF"),
        ["F2SuccessBrush"] = Brush("#6CCB5F"),
        ["F2SuccessBgBrush"] = Brush("#246CCB5F"),
        ["F2WarningBrush"] = Brush("#FCE100"),
        ["F2WarningBgBrush"] = Brush("#22FCE100"),
        ["F2DangerBrush"] = Brush("#FF99A4"),
        ["F2DangerBgBrush"] = Brush("#26FF99A4"),
        ["F2InfoBrush"] = Brush("#60CDFF"),
        ["F2InfoBgBrush"] = Brush("#2060CDFF"),
        ["F2NeutralBgBrush"] = Brush("#18FFFFFF"),
        ["F2TerminalBgBrush"] = Brush("#0E1116"),
        ["F2TerminalFgBrush"] = Brush("#E6EDF3"),
        ["F2TerminalBorderBrush"] = Brush("#28FFFFFF"),
        ["F2ShadowColor"] = Color.Parse("#55000000"),
        ["F2HeroStartBrush"] = Brush("#1E2A36"),
        ["F2HeroEndBrush"] = Brush("#22252A"),
    };

    static SolidColorBrush Brush(string hex) => new(Color.Parse(hex));

    public static BoxShadows CardShadow(bool subtle = true) =>
        new(new BoxShadow
        {
            Blur = subtle ? 8 : 16,
            OffsetY = subtle ? 2 : 4,
            Color = Color.Parse(subtle ? "#18000000" : "#26000000")
        });

    public static IBrush Fallback(string key) => (ResolveVariant(ChrixUiPreferences.Theme) == ThemeVariant.Dark
        ? BuildDark() : BuildLight())[key] as IBrush ?? Brushes.Transparent;

    public static Avalonia.Controls.Documents.Inline? _ { get; }
}
