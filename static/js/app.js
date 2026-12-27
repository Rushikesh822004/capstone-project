(function () {
    "use strict";

    var THEME_STORAGE_KEY = "csr-theme";

    function getPreferredTheme() {
        var stored = null;
        try {
            stored = window.localStorage.getItem(THEME_STORAGE_KEY);
        } catch (_err) {
            stored = null;
        }
        if (stored === "light" || stored === "dark") {
            return stored;
        }
        if (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) {
            return "dark";
        }
        return "light";
    }

    function updateThemeButton(theme) {
        var toggleBtn = document.getElementById("themeToggleBtn");
        if (!toggleBtn) {
            return;
        }
        var isDark = theme === "dark";
        toggleBtn.setAttribute("aria-pressed", isDark ? "true" : "false");
        toggleBtn.setAttribute(
            "aria-label",
            isDark ? "Switch to light theme" : "Switch to dark theme"
        );

        var iconEl = toggleBtn.querySelector("[data-theme-icon]");
        var labelEl = toggleBtn.querySelector("[data-theme-label]");
        if (iconEl) {
            iconEl.className = isDark ? "fas fa-sun" : "fas fa-moon";
        }
        if (labelEl) {
            labelEl.textContent = isDark ? "Light" : "Dark";
        }
    }

    function applyTheme(theme, persist) {
        document.documentElement.setAttribute("data-bs-theme", theme);
        if (persist) {
            try {
                window.localStorage.setItem(THEME_STORAGE_KEY, theme);
            } catch (_err) {
                // Ignore storage quota or private browsing errors.
            }
        }
        updateThemeButton(theme);
        document.dispatchEvent(
            new CustomEvent("csr:themechange", { detail: { theme: theme } })
        );
    }

    function initThemeToggle() {
        var initialTheme =
            document.documentElement.getAttribute("data-bs-theme") || getPreferredTheme();
        updateThemeButton(initialTheme);

        var toggleBtn = document.getElementById("themeToggleBtn");
        if (toggleBtn) {
            toggleBtn.addEventListener("click", function () {
                var current =
                    document.documentElement.getAttribute("data-bs-theme") || "light";
                var nextTheme = current === "dark" ? "light" : "dark";
                applyTheme(nextTheme, true);
            });
        }

        if (window.matchMedia) {
            var media = window.matchMedia("(prefers-color-scheme: dark)");
            var onSystemChange = function (event) {
                var stored = null;
                try {
                    stored = window.localStorage.getItem(THEME_STORAGE_KEY);
                } catch (_err) {
                    stored = null;
                }
                if (stored !== "light" && stored !== "dark") {
                    applyTheme(event.matches ? "dark" : "light", false);
                }
            };
            if (typeof media.addEventListener === "function") {
                media.addEventListener("change", onSystemChange);
            }
        }
    }

    function initLoadingForms() {
        var forms = document.querySelectorAll("form[data-loading-form]");
        forms.forEach(function (form) {
            form.addEventListener("submit", function (event) {
                if (typeof form.checkValidity === "function" && !form.checkValidity()) {
                    return;
                }
                var submitBtn =
                    (event && event.submitter && event.submitter.tagName === "BUTTON")
                        ? event.submitter
                        : form.querySelector('button[type="submit"]');
                if (!submitBtn || submitBtn.disabled) {
                    return;
                }
                var loadingText =
                    submitBtn.getAttribute("data-loading-text") || "Working...";
                window.setTimeout(function () {
                    submitBtn.disabled = true;
                    submitBtn.textContent = loadingText;
                }, 0);
            });
        });
    }

    function initSafeShareActions() {
        var reviewButtons = document.querySelectorAll("[data-safe-share-review]");
        reviewButtons.forEach(function (btn) {
            btn.addEventListener("click", function () {
                var cmEl = document.querySelector(".CodeMirror");
                if (cmEl && cmEl.CodeMirror && typeof cmEl.CodeMirror.focus === "function") {
                    cmEl.scrollIntoView({ behavior: "smooth", block: "center" });
                    cmEl.CodeMirror.focus();
                    return;
                }
                var codeField = document.getElementById("id_code");
                if (codeField) {
                    codeField.scrollIntoView({ behavior: "smooth", block: "center" });
                    codeField.focus();
                }
            });
        });
    }

    document.addEventListener("DOMContentLoaded", function () {
        initThemeToggle();
        initLoadingForms();
        initSafeShareActions();
    });
})();
