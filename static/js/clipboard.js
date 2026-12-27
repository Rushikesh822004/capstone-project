(function () {
    "use strict";

    function fallbackCopyText(text) {
        var textarea = document.createElement("textarea");
        textarea.value = text;
        textarea.setAttribute("readonly", "");
        textarea.style.position = "fixed";
        textarea.style.left = "-9999px";
        textarea.style.top = "0";
        document.body.appendChild(textarea);

        var copied = false;
        try {
            textarea.focus();
            textarea.select();
            textarea.setSelectionRange(0, text.length);
            copied = Boolean(document.execCommand && document.execCommand("copy"));
        } catch (_err) {
            copied = false;
        } finally {
            document.body.removeChild(textarea);
        }
        return copied;
    }

    async function copyTextToClipboard(text) {
        if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
            try {
                await navigator.clipboard.writeText(text);
                return true;
            } catch (_err) {
                // Fall back to execCommand when Clipboard API rejects or is blocked.
            }
        }
        return fallbackCopyText(text);
    }

    function showFeedback(button, feedbackEl, ok, successText, failureText) {
        if (feedbackEl) {
            feedbackEl.textContent = ok ? successText : failureText;
            feedbackEl.classList.remove("text-success", "text-danger");
            feedbackEl.classList.add(ok ? "text-success" : "text-danger");
        }
        if (!ok || !button) {
            return;
        }
        if (!button.dataset.originalHtml) {
            button.dataset.originalHtml = button.innerHTML;
        }
        button.textContent = "Copied!";
        window.clearTimeout(Number(button.dataset.resetTimerId || 0));
        var timerId = window.setTimeout(function () {
            if (button.dataset.originalHtml) {
                button.innerHTML = button.dataset.originalHtml;
            }
        }, 2000);
        button.dataset.resetTimerId = String(timerId);
    }

    function getRawSnippetText(sourceId) {
        var jsonEl = document.getElementById(sourceId);
        if (jsonEl) {
            try {
                return JSON.parse(jsonEl.textContent || '""');
            } catch (_err) {
                return null;
            }
        }
        var codeEl = document.querySelector(".code-block code");
        return codeEl ? codeEl.textContent : null;
    }

    document.addEventListener("DOMContentLoaded", function () {
        var shareBtn = document.getElementById("copyShareLinkBtn");
        if (shareBtn) {
            shareBtn.addEventListener("click", async function () {
                var input = document.getElementById(shareBtn.dataset.copyInput || "shareLink");
                var feedbackEl = document.getElementById(shareBtn.dataset.feedbackTarget || "shareLinkFeedback");
                if (!input) {
                    showFeedback(shareBtn, feedbackEl, false, "", "Share link input not found.");
                    return;
                }
                var ok = await copyTextToClipboard(input.value);
                showFeedback(
                    shareBtn,
                    feedbackEl,
                    ok,
                    "Share link copied to clipboard.",
                    "Could not copy share link automatically. Please copy it manually."
                );
            });
        }

        var codeBtn = document.getElementById("copyCodeBtn");
        if (codeBtn) {
            codeBtn.addEventListener("click", async function () {
                var feedbackEl = document.getElementById(codeBtn.dataset.feedbackTarget || "copyCodeFeedback");
                var rawCode = getRawSnippetText(codeBtn.dataset.copyTarget || "snippetRawCode");
                if (rawCode === null) {
                    showFeedback(codeBtn, feedbackEl, false, "", "Unable to read snippet code.");
                    return;
                }
                var ok = await copyTextToClipboard(rawCode);
                showFeedback(
                    codeBtn,
                    feedbackEl,
                    ok,
                    "Code copied to clipboard.",
                    "Could not copy code automatically. Please copy it manually."
                );
            });
        }
    });
})();
