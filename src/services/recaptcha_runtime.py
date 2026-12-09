"""Shared reCAPTCHA execution helpers for local browser providers."""

import json


TRUSTED_RECAPTCHA_HOOK_SOURCE = r"""
(() => {
    if (window.__flow2apiTrustedRecaptchaHookInstalled) return;
    Object.defineProperty(
        window,
        '__flow2apiTrustedRecaptchaHookInstalled',
        { value: true }
    );

    const storageKey = '__flow2apiTrustedRecaptchaExecute';
    const originalBind = Function.prototype.bind;
    Function.prototype.bind = function(thisArg, ...args) {
        const bound = originalBind.call(this, thisArg, ...args);
        try {
            const enterprise = window.grecaptcha && window.grecaptcha.enterprise;
            if (
                !window[storageKey] &&
                enterprise &&
                this === enterprise.execute &&
                typeof bound === 'function'
            ) {
                window[storageKey] = bound;
            }
        } catch (error) {}
        return bound;
    };

    if (typeof WeakMap === 'function' && WeakMap.prototype && typeof WeakMap.prototype.set === 'function') {
        const originalWeakMapSet = WeakMap.prototype.set;
        WeakMap.prototype.set = function(key, value) {
            try {
                const enterprise = window.grecaptcha && window.grecaptcha.enterprise;
                if (
                    !window[storageKey] &&
                    enterprise &&
                    key === enterprise &&
                    typeof value === 'function' &&
                    !String(value).includes('extension_hijack_detected')
                ) {
                    window[storageKey] = value;
                }
            } catch (error) {}
            return originalWeakMapSet.call(this, key, value);
        };
    }

    const originalDefineProperty = Object.defineProperty;
    Object.defineProperty = function(target, prop, descriptor) {
        try {
            const enterprise = window.grecaptcha && window.grecaptcha.enterprise;
            if (
                !window[storageKey] &&
                enterprise &&
                target === enterprise &&
                prop === 'execute' &&
                typeof target.execute === 'function' &&
                !String(target.execute).includes('extension_hijack_detected')
            ) {
                window[storageKey] = originalBind.call(target.execute, target);
            }
        } catch (error) {}
        return originalDefineProperty.call(this, target, prop, descriptor);
    };

    // New Flow replaces the public execute wrapper with an assignment that
    // overwrites the caller action by extension_hijack_detected. Preserve the
    // requested action when that exact assignment shape is used.
    Object.defineProperty(
        window,
        '__flow2apiRecaptchaActionGuardInstalled',
        { value: true }
    );
    const originalAssign = Object.assign;
    Object.assign = function(target, ...sources) {
        let nextSources = sources;
        if (sources.length >= 2) {
            const previous = sources[sources.length - 2];
            const last = sources[sources.length - 1];
            if (
                previous &&
                typeof previous.action === 'string' &&
                previous.action &&
                last &&
                last.action === 'extension_hijack_detected'
            ) {
                nextSources = sources.slice(0, -1);
            }
        }
        return originalAssign.call(this, target, ...nextSources);
    };
})();
"""

RECAPTCHA_EXECUTE_SOURCE = r"""(async (siteKey, requestedAction, timeoutMs) => {
            const storageKey = '__flow2apiTrustedRecaptchaExecute';
            const deadline = Date.now() + Math.max(0, timeoutMs);
            const captured = window[storageKey];
            const enterprise = window.grecaptcha && window.grecaptcha.enterprise;
            const debug = {
                hookInstalled: !!window.__flow2apiTrustedRecaptchaHookInstalled,
                actionGuard: !!window.__flow2apiRecaptchaActionGuardInstalled,
                captured: typeof captured === 'function',
                executeType: enterprise ? typeof enterprise.execute : 'missing',
                renderType: enterprise ? typeof enterprise.render : 'missing'
            };
            const errors = [];
            const strategies = [];
            let container = null;

            if (typeof captured === 'function') {
                strategies.push(['captured', () => captured(siteKey, {action: requestedAction})]);
            }
            if (enterprise && typeof enterprise.execute === 'function') {
                let executeSource = '';
                try { executeSource = String(enterprise.execute); } catch (error) {}
                const isHijackWrapper = executeSource.includes('extension_hijack_detected');
                const usesObjectAssignHijack =
                    isHijackWrapper &&
                    (executeSource.includes('Object.assign') || executeSource.includes('.assign('));
                if (isHijackWrapper && (!debug.actionGuard || !usesObjectAssignHijack)) {
                    // Dec 2026 Flow defines `f => e(f, {action: "extension_hijack_detected"})`
                    // without Object.assign; calling public execute directly would send
                    // `extension_hijack_detected` and trigger PUBLIC_ERROR_UNUSUAL_ACTIVITY.
                    if (typeof captured !== 'function') {
                        errors.push('trusted reCAPTCHA action guard is unavailable');
                    }
                } else {
                    strategies.push(['direct', () => enterprise.execute.call(
                        enterprise, siteKey, {action: requestedAction}
                    )]);
                    if (typeof enterprise.render === 'function') {
                        strategies.push(['render', () => {
                            container = document.createElement('div');
                            container.setAttribute('data-flow2api-recaptcha', '1');
                            container.style.display = 'none';
                            (document.body || document.documentElement).appendChild(container);
                            const clientId = enterprise.render(
                                container, {sitekey: siteKey, size: 'invisible', action: requestedAction}
                            );
                            return enterprise.execute.call(
                                enterprise, clientId, {action: requestedAction}
                            );
                        }]);
                    }
                }
            }

            const attempts = [];
            let successfulToken = null;
            let resolveSuccess;
            const successPromise = new Promise(resolve => { resolveSuccess = resolve; });
            const waitForResult = async (completion, waitMs) => {
                let timer;
                try {
                    await Promise.race([
                        successPromise,
                        completion,
                        new Promise(resolve => {
                            timer = setTimeout(resolve, Math.max(0, waitMs));
                        })
                    ]);
                } finally {
                    clearTimeout(timer);
                }
            };

            try {
                for (let index = 0; index < strategies.length; index += 1) {
                    const [label, factory] = strategies[index];
                    const remaining = deadline - Date.now();
                    if (remaining <= 0) {
                        errors.push(label + ': total execute timeout');
                        break;
                    }
                    const attempt = {label, settled: false};
                    attempt.promise = Promise.resolve().then(factory).then(token => {
                        attempt.settled = true;
                        const normalized = typeof token === 'string' ? token.trim() : '';
                        if (!normalized) {
                            errors.push(label + ': empty token');
                        } else if (Date.now() >= deadline) {
                            errors.push(label + ': total execute timeout');
                        } else if (!successfulToken) {
                            successfulToken = normalized;
                            resolveSuccess(normalized);
                        }
                    }, error => {
                        attempt.settled = true;
                        errors.push(label + ': ' + (error && error.message ? error.message : String(error)));
                    });
                    attempts.push(attempt);
                    // Launch fallbacks without discarding earlier pending results.
                    const attemptMs = Math.max(1, Math.floor(remaining / (strategies.length - index)));
                    await waitForResult(attempt.promise, attemptMs);
                    if (successfulToken) return {ok: true, token: successfulToken, debug};
                }
                const remaining = deadline - Date.now();
                if (remaining > 0 && attempts.some(attempt => !attempt.settled)) {
                    await waitForResult(
                        Promise.all(attempts.map(attempt => attempt.promise)), remaining
                    );
                }
                if (successfulToken) return {ok: true, token: successfulToken, debug};
                for (const attempt of attempts) {
                    if (!attempt.settled) errors.push(attempt.label + ': total execute timeout');
                }
                return {
                    ok: false,
                    error: errors.join(' | ') || 'reCAPTCHA execute is unavailable',
                    debug
                };
            } finally {
                if (container) container.remove();
            }
        })(__SITE_KEY__, __REQUESTED_ACTION__, __TIMEOUT_MS__)"""


def build_recaptcha_execute_script(site_key: str, action: str, timeout_ms: int) -> str:
    return (
        RECAPTCHA_EXECUTE_SOURCE
        .replace("__SITE_KEY__", json.dumps(site_key))
        .replace("__REQUESTED_ACTION__", json.dumps(action))
        .replace("__TIMEOUT_MS__", json.dumps(timeout_ms))
    )
