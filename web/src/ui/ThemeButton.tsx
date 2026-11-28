import { Button } from "./controls";
import { toggleTheme, useTheme } from "../lib/theme";
import { useT } from "../i18n";

export function ThemeButton() {
  const theme = useTheme();
  const t = useT();
  return (
    <Button
      variant="ghost"
      iconOnly
      icon={theme === "dark" ? "sun" : "moon"}
      aria-label={theme === "dark" ? t("theme.toLight") : t("theme.toDark")}
      title={theme === "dark" ? t("theme.toLight") : t("theme.toDark")}
      onClick={toggleTheme}
    />
  );
}
