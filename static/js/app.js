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

    function setButtonLoading(submitBtn, loadingText) {
        if (!submitBtn) {
            return;
        }
        submitBtn.disabled = true;
        submitBtn.setAttribute("aria-busy", "true");
        submitBtn.replaceChildren();
        var spinner = document.createElement("span");
        spinner.className = "csr-spinner me-1";
        spinner.setAttribute("aria-hidden", "true");
        submitBtn.appendChild(spinner);
        submitBtn.appendChild(document.createTextNode(loadingText));
    }

    function initLoadingForms() {
        var forms = document.querySelectorAll("form[data-loading-form]");
        forms.forEach(function (form) {
            form.addEventListener("submit", function (event) {
                if (form.dataset.confirmBypass !== "1" && form.hasAttribute("data-confirm-message")) {
                    return;
                }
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
                    setButtonLoading(submitBtn, loadingText);
                }, 0);
            });
        });
    }

    function initConfirmModals() {
        var modalEl = document.getElementById("csrConfirmModal");
        if (!modalEl || typeof window.bootstrap === "undefined" || !window.bootstrap.Modal) {
            return;
        }
        var modal = new window.bootstrap.Modal(modalEl);
        var titleEl = document.getElementById("csrConfirmModalTitle");
        var messageEl = document.getElementById("csrConfirmModalMessage");
        var acceptBtn = document.getElementById("csrConfirmModalAccept");
        var pendingForm = null;

        document.addEventListener("submit", function (event) {
            var form = event.target;
            if (!form || !form.matches || !form.matches("form[data-confirm-message]")) {
                return;
            }
            if (form.dataset.confirmBypass === "1") {
                form.dataset.confirmBypass = "0";
                return;
            }
            event.preventDefault();
            pendingForm = form;

            if (titleEl) {
                titleEl.textContent = form.getAttribute("data-confirm-title") || "Confirm action";
            }
            if (messageEl) {
                messageEl.textContent = form.getAttribute("data-confirm-message") || "Are you sure you want to continue?";
            }
            if (acceptBtn) {
                var variant = form.getAttribute("data-confirm-variant") || "danger";
                acceptBtn.className = "btn btn-" + variant;
                acceptBtn.textContent = form.getAttribute("data-confirm-label") || "Confirm";
            }
            modal.show();
        });

        if (acceptBtn) {
            acceptBtn.addEventListener("click", function () {
                if (!pendingForm) {
                    modal.hide();
                    return;
                }
                var formToSubmit = pendingForm;
                pendingForm = null;
                formToSubmit.dataset.confirmBypass = "1";
                modal.hide();
                if (typeof formToSubmit.requestSubmit === "function") {
                    formToSubmit.requestSubmit();
                } else {
                    formToSubmit.submit();
                }
            });
        }

        modalEl.addEventListener("hidden.bs.modal", function () {
            pendingForm = null;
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
        initConfirmModals();
        initSafeShareActions();
    });
})();
