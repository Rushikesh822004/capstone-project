"use strict";

self.onmessage = function (event) {
    var payload = event && event.data ? event.data : {};
    var code = typeof payload.code === "string" ? payload.code : "";
    var inputData = typeof payload.inputData === "string" ? payload.inputData : "";
    var maxOutputChars = Number(payload.maxOutputChars) > 0 ? Number(payload.maxOutputChars) : 10000;

    var outputChunks = [];
    var outputLength = 0;

    function OutputLimitError(message) {
        this.name = "OutputLimitError";
        this.message = message;
    }

    function appendOutput(text) {
        var str = text === undefined ? "undefined" : String(text);
        var nextChunk = outputChunks.length > 0 ? "\n" + str : str;
        if (outputLength + nextChunk.length > maxOutputChars) {
            throw new OutputLimitError(
                "Output exceeded maximum limit of " + maxOutputChars + " characters."
            );
        }
        outputChunks.push(str);
        outputLength += nextChunk.length;
    }

    function formatArgs(args) {
        var parts = [];
        for (var i = 0; i < args.length; i += 1) {
            var item = args[i];
            if (typeof item === "string") {
                parts.push(item);
            } else if (typeof item === "object" && item !== null) {
                try {
                    parts.push(JSON.stringify(item));
                } catch (_err) {
                    parts.push(String(item));
                }
            } else {
                parts.push(String(item));
            }
        }
        return parts.join(" ");
    }

    var safeConsole = {
        log: function () {
            appendOutput(formatArgs(arguments));
        },
        info: function () {
            appendOutput(formatArgs(arguments));
        },
        warn: function () {
            appendOutput(formatArgs(arguments));
        },
        error: function () {
            appendOutput(formatArgs(arguments));
        }
    };

    var normalizedInput = inputData.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
    var lines = normalizedInput === "" ? [] : normalizedInput.split("\n");
    var lineIndex = 0;
    function readline() {
        if (lineIndex < lines.length) {
            var current = lines[lineIndex];
            lineIndex += 1;
            return current;
        }
        return "";
    }

    function hasPrintedOutput() {
        return outputChunks.length > 0;
    }

    try {
        // User snippet executes inside a strict function scope with shadowed worker network APIs.
        var runner = new Function(
            "input",
            "stdin",
            "lines",
            "readline",
            "console",
            "__csrHasOutput",
            "fetch",
            "XMLHttpRequest",
            "WebSocket",
            "EventSource",
            "importScripts",
            "indexedDB",
            "BroadcastChannel",
            "caches",
            '"use strict";\n' +
                code +
                '\n;if (!__csrHasOutput()) {' +
                '  if (typeof solve === "function") return solve(input);' +
                '  if (typeof main === "function") return main(input);' +
                '}'
        );

        var returnVal = runner(
            inputData,
            inputData,
            lines.slice(),
            readline,
            safeConsole,
            hasPrintedOutput,
            undefined,
            undefined,
            undefined,
            undefined,
            undefined,
            undefined,
            undefined,
            undefined
        );

        if (!hasPrintedOutput() && returnVal !== undefined) {
            if (typeof returnVal === "object" && returnVal !== null) {
                try {
                    appendOutput(JSON.stringify(returnVal));
                } catch (_err) {
                    appendOutput(String(returnVal));
                }
            } else {
                appendOutput(String(returnVal));
            }
        }

        self.postMessage({
            status: "ok",
            actualOutput: outputChunks.join("\n"),
            errorMessage: ""
        });
    } catch (err) {
        var errName = err && err.name ? String(err.name) : "Error";
        var errMsg = err && err.message ? String(err.message) : String(err);
        self.postMessage({
            status: "error",
            actualOutput: outputChunks.join("\n"),
            errorMessage: (errName + ": " + errMsg).slice(0, 300)
        });
    }
};
