(function () {
    "use strict";

    // Maps every CodeSnippet.LANGUAGE_CHOICES key to CodeMirror 6.65.7 mode specs.
    // Languages without a built-in CodeMirror 5 mode (graphql, makefile) fall back to plain text ('null')
    // while retaining full Prism.js highlighting on detail and share views.
    var LANGUAGE_MODE_MAP = {
        markup: "htmlmixed",
        css: "css",
        javascript: "javascript",
        typescript: { name: "javascript", typescript: true },
        jsx: "jsx",
        tsx: "text/typescript-jsx",
        python: "python",
        java: "text/x-java",
        c: "text/x-csrc",
        cpp: "text/x-c++src",
        csharp: "text/x-csharp",
        objectivec: "text/x-objectivec",
        go: "go",
        rust: "rust",
        sql: "sql",
        json: { name: "javascript", json: true },
        bash: "shell",
        shell: "shell",
        sh: "shell",
        markdown: "markdown",
        ruby: "ruby",
        php: "application/x-httpd-php",
        kotlin: "text/x-kotlin",
        scala: "text/x-scala",
        yaml: "yaml",
        ini: "properties",
        docker: "dockerfile",
        r: "r",
        matlab: "octave",
        julia: "julia",
        perl: "perl",
        lua: "lua",
        powershell: "powershell",
        graphql: "null",
        makefile: "null",
        text: "null"
    };

    function getCodeMirrorTheme() {
        var docTheme = document.documentElement.getAttribute("data-bs-theme") || "light";
        return docTheme === "dark" ? "material-darker" : "default";
    }

    function updateMetrics(editor, metricsEl) {
        if (!metricsEl) {
            return;
        }
        var lines = editor.lineCount();
        var chars = editor.getValue().length;
        metricsEl.textContent = lines + (lines === 1 ? " line" : " lines") + " \u00b7 " + chars + " chars";
    }

    function updateLanguageBadge(selectEl, badgeEl) {
        if (!selectEl || !badgeEl) {
            return;
        }
        var selectedOption = selectEl.options[selectEl.selectedIndex];
        badgeEl.textContent = selectedOption ? selectedOption.textContent : "Plain Text";
    }

    function initSnippetEditor() {
        var textarea = document.getElementById("id_code");
        if (!textarea || typeof window.CodeMirror !== "function") {
            return;
        }

        var languageSelect = document.getElementById("id_language");
        var badgeEl = document.getElementById("editorLanguageBadge");
        var metricsEl = document.getElementById("editorMetrics");
        var wrapBtn = document.getElementById("editorWrapToggleBtn");

        var initialLang = languageSelect ? languageSelect.value : "python";
        var initialMode = Object.prototype.hasOwnProperty.call(LANGUAGE_MODE_MAP, initialLang)
            ? LANGUAGE_MODE_MAP[initialLang]
            : "null";

        var editor = window.CodeMirror.fromTextArea(textarea, {
            mode: initialMode,
            theme: getCodeMirrorTheme(),
            lineNumbers: true,
            lineWrapping: false,
            indentUnit: 4,
            tabSize: 4,
            indentWithTabs: false,
            autoCloseBrackets: true,
            matchBrackets: true,
            viewportMargin: 20,
            extraKeys: {
                Tab: function (cm) {
                    if (cm.somethingSelected()) {
                        cm.indentSelection("add");
                    } else {
                        cm.replaceSelection("    ", "end");
                    }
                },
                "Shift-Tab": function (cm) {
                    cm.indentSelection("subtract");
                },
                Esc: function (cm) {
                    cm.getInputField().blur();
                }
            }
        });

        var wrapper = editor.getWrapperElement();
        if (wrapper) {
            wrapper.setAttribute("aria-label", "Code editor");
        }
        // Prevent browser error on hidden required textarea while preserving server validation and fallback required
        textarea.removeAttribute("required");

        updateLanguageBadge(languageSelect, badgeEl);
        updateMetrics(editor, metricsEl);

        editor.on("change", function () {
            editor.save();
            updateMetrics(editor, metricsEl);
        });

        if (languageSelect) {
            languageSelect.addEventListener("change", function () {
                var lang = languageSelect.value;
                var nextMode = Object.prototype.hasOwnProperty.call(LANGUAGE_MODE_MAP, lang)
                    ? LANGUAGE_MODE_MAP[lang]
                    : "null";
                editor.setOption("mode", nextMode);
                updateLanguageBadge(languageSelect, badgeEl);
            });
        }

        if (wrapBtn) {
            wrapBtn.addEventListener("click", function () {
                var nextWrap = !editor.getOption("lineWrapping");
                editor.setOption("lineWrapping", nextWrap);
                wrapBtn.setAttribute("aria-pressed", nextWrap ? "true" : "false");
                wrapBtn.textContent = nextWrap ? "Wrap: On" : "Wrap: Off";
            });
        }

        document.addEventListener("csr:themechange", function () {
            editor.setOption("theme", getCodeMirrorTheme());
        });

        var form = textarea.form;
        if (form) {
            form.addEventListener("submit", function () {
                editor.save();
            });
        }
    }

    document.addEventListener("DOMContentLoaded", initSnippetEditor);
})();
