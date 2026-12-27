(function () {
    "use strict";

    var WORKER_SCRIPT_PATH = "/static/js/workers/js_runner_worker.js";

    function getCookie(name) {
        if (!document.cookie) {
            return "";
        }
        var cookies = document.cookie.split(";");
        for (var i = 0; i < cookies.length; i += 1) {
            var part = cookies[i].trim();
            if (part.indexOf(name + "=") === 0) {
                return decodeURIComponent(part.slice(name.length + 1));
            }
        }
        return "";
    }

    function getCsrfToken() {
        var input = document.querySelector('#runnerCsrfForm input[name="csrfmiddlewaretoken"]');
        if (input && input.value) {
            return input.value;
        }
        return getCookie("csrftoken");
    }

    function runSingleTestInWorker(code, testCase, timeoutMs, maxOutputChars) {
        return new Promise(function (resolve) {
            var settled = false;
            var worker = null;
            var timerId = null;

            function finish(result) {
                if (settled) {
                    return;
                }
                settled = true;
                if (timerId !== null) {
                    window.clearTimeout(timerId);
                }
                if (worker) {
                    try {
                        worker.terminate();
                    } catch (_err) {
                        // Ignore termination errors
                    }
                }
                resolve(result);
            }

            try {
                worker = new Worker(WORKER_SCRIPT_PATH);
            } catch (err) {
                finish({
                    test_case_id: testCase.id,
                    status: "error",
                    actual_output: "",
                    error_message: "Unable to start isolated Web Worker: " + (err && err.message ? err.message : String(err))
                });
                return;
            }

            timerId = window.setTimeout(function () {
                finish({
                    test_case_id: testCase.id,
                    status: "timeout",
                    actual_output: "",
                    error_message: "Execution timed out after " + timeoutMs + "ms."
                });
            }, timeoutMs);

            worker.onmessage = function (event) {
                var msg = event && event.data ? event.data : {};
                var rawStatus = msg.status === "ok" ? "ok" : "error";
                finish({
                    test_case_id: testCase.id,
                    status: rawStatus,
                    actual_output: typeof msg.actualOutput === "string" ? msg.actualOutput : "",
                    error_message: typeof msg.errorMessage === "string" ? msg.errorMessage : ""
                });
            };

            worker.onerror = function (event) {
                finish({
                    test_case_id: testCase.id,
                    status: "error",
                    actual_output: "",
                    error_message: event && event.message ? event.message : "Worker execution error."
                });
            };

            worker.postMessage({
                code: code,
                inputData: testCase.inputData || "",
                maxOutputChars: maxOutputChars
            });
        });
    }

    function createStatusBadge(status) {
        var span = document.createElement("span");
        var icon = document.createElement("i");
        icon.setAttribute("aria-hidden", "true");
        if (status === "passed") {
            span.className = "badge text-bg-success";
            icon.className = "fas fa-check me-1";
            span.appendChild(icon);
            span.appendChild(document.createTextNode("Passed"));
        } else if (status === "failed") {
            span.className = "badge text-bg-danger";
            icon.className = "fas fa-times me-1";
            span.appendChild(icon);
            span.appendChild(document.createTextNode("Failed"));
        } else if (status === "error") {
            span.className = "badge text-bg-warning";
            icon.className = "fas fa-exclamation-triangle me-1";
            span.appendChild(icon);
            span.appendChild(document.createTextNode("Error"));
        } else {
            span.className = "badge text-bg-secondary";
            icon.className = "fas fa-minus me-1";
            span.appendChild(icon);
            span.appendChild(document.createTextNode("Not Run"));
        }
        return span;
    }

    function createVerifiedBadge() {
        var span = document.createElement("span");
        span.className = "badge text-bg-info csr-verified-badge";
        span.title = "Browser-tested: required tests passed in the author's browser; output checked by server (not independently server-executed)";
        var icon = document.createElement("i");
        icon.className = "fas fa-circle-check me-1";
        icon.setAttribute("aria-hidden", "true");
        span.appendChild(icon);
        span.appendChild(document.createTextNode("Browser-tested"));
        return span;
    }

    function updateVerificationDom(data) {
        var badgeSlots = document.querySelectorAll("[data-verified-badge-slot]");
        badgeSlots.forEach(function (slot) {
            slot.replaceChildren();
            if (data.verified) {
                slot.appendChild(createVerifiedBadge());
            }
        });

        var summaryEl = document.getElementById("verificationSummaryText");
        if (summaryEl && data.summary) {
            var s = data.summary;
            var summaryParts = [
                s.required_passed + "/" + s.required_total + " required passed"
            ];
            if (s.optional_total > 0) {
                summaryParts.push(s.optional_passed + "/" + s.optional_total + " optional passed");
            }
            summaryEl.textContent = summaryParts.join(" · ");
        }

        if (Array.isArray(data.results)) {
            data.results.forEach(function (row) {
                var card = document.querySelector('[data-test-case-id="' + row.test_case_id + '"]');
                if (!card) {
                    return;
                }
                var statusSlot = card.querySelector("[data-test-status-slot]");
                if (statusSlot) {
                    statusSlot.replaceChildren(createStatusBadge(row.status));
                }

                var actualWrap = card.querySelector("[data-test-actual-wrap]");
                var actualPre = card.querySelector("[data-test-actual-output]");
                if (actualWrap && actualPre) {
                    if (row.actual_output) {
                        actualPre.textContent = row.actual_output;
                        actualWrap.classList.remove("d-none");
                    } else if (row.status === "passed" || row.status === "failed") {
                        actualPre.textContent = "(empty output)";
                        actualWrap.classList.remove("d-none");
                    } else {
                        actualPre.textContent = "";
                        actualWrap.classList.add("d-none");
                    }
                }

                var errWrap = card.querySelector("[data-test-error-wrap]");
                var errText = card.querySelector("[data-test-error-message]");
                if (errWrap && errText) {
                    if (row.error_message) {
                        errText.textContent = row.error_message;
                        errWrap.classList.remove("d-none");
                    } else {
                        errText.textContent = "";
                        errWrap.classList.add("d-none");
                    }
                }
            });
        }
    }

    function setRunnerStatus(message, tone) {
        var statusEl = document.getElementById("testRunnerStatus");
        if (!statusEl) {
            return;
        }
        statusEl.className = "small fw-medium";
        if (tone === "success") {
            statusEl.classList.add("text-success");
        } else if (tone === "danger") {
            statusEl.classList.add("text-danger");
        } else if (tone === "warning") {
            statusEl.classList.add("text-warning-emphasis");
        } else {
            statusEl.classList.add("text-muted");
        }
        statusEl.textContent = message;
    }

    document.addEventListener("DOMContentLoaded", function () {
        var configEl = document.getElementById("snippetRunnerConfig");
        var runBtn = document.getElementById("runTestsBtn");
        if (!configEl || !runBtn) {
            return;
        }

        var config = null;
        try {
            config = JSON.parse(configEl.textContent);
        } catch (_err) {
            return;
        }

        runBtn.addEventListener("click", async function () {
            if (!config || !Array.isArray(config.testCases) || config.testCases.length === 0) {
                return;
            }
            if (typeof Worker === "undefined") {
                setRunnerStatus("Web Workers are not supported in this browser.", "danger");
                return;
            }

            runBtn.disabled = true;
            var originalHtml = runBtn.innerHTML;
            runBtn.textContent = "Running Tests...";

            var collectedResults = [];
            try {
                for (var i = 0; i < config.testCases.length; i += 1) {
                    setRunnerStatus(
                        "Running test " + (i + 1) + " of " + config.testCases.length + "...",
                        "muted"
                    );
                    var outcome = await runSingleTestInWorker(
                        config.code,
                        config.testCases[i],
                        config.timeoutMs || 2000,
                        config.maxOutputChars || 10000
                    );
                    collectedResults.push(outcome);
                }

                setRunnerStatus("Checking submitted test output on server...", "muted");
                var response = await fetch(config.verifyUrl, {
                    method: "POST",
                    credentials: "same-origin",
                    headers: {
                        "Content-Type": "application/json",
                        "X-CSRFToken": getCsrfToken()
                    },
                    body: JSON.stringify({
                        challenge: config.challenge,
                        results: collectedResults
                    })
                });

                var payload = await response.json();
                if (!response.ok) {
                    setRunnerStatus(
                        payload && payload.error ? payload.error : "Test check failed.",
                        "danger"
                    );
                    return;
                }

                updateVerificationDom(payload);
                if (payload.verified) {
                    setRunnerStatus("All required browser tests passed and matched on the server. Status: Browser-tested (not independently server-verified).", "success");
                } else {
                    setRunnerStatus(
                        "Tests completed. Fix required test failures or errors to earn the Browser-tested status.",
                        "warning"
                    );
                }
            } catch (_err) {
                setRunnerStatus("Unable to complete verification run.", "danger");
            } finally {
                runBtn.disabled = false;
                runBtn.innerHTML = originalHtml;
            }
        });
    });
})();
