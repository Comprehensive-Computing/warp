// W3C Execute Async Script. Run requests in the temporary browser profile so
// Warpgate's cookies (including HttpOnly session cookies) stay in that profile.
const [origin, path, body, finish] = arguments;
if (location.origin !== origin || !/^\/@warpgate\/?$/.test(location.pathname)) {
    finish({ status: 401 });
    return;
}
const controller = new AbortController();
const timer = setTimeout(() => controller.abort(), 15000);
fetch(origin + "/@warpgate/api/" + path, {
    method: body === null ? "GET" : "POST",
    headers: body === null ? {} : { "Content-Type": "application/json" },
    body: body === null ? undefined : JSON.stringify(body),
    credentials: "same-origin",
    mode: "same-origin",
    cache: "no-store",
    redirect: "error",
    signal: controller.signal
}).then(async response => {
    if (!response.ok || response.status === 204) {
        finish({ status: response.status });
        return;
    }
    const data = await response.json();
    finish({ status: response.status, data });
}).catch(() => finish({ status: 0 })).finally(() => clearTimeout(timer));
