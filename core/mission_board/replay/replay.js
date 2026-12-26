"use strict";

const demoFlows = [
    {timestamp_start: 1798286400, method: "GET", url: "https://portal.example.test/", status_code: 200, duration_ms: 36},
    {timestamp_start: 1798286413, method: "GET", url: "https://api.example.test/api/health", status_code: 200, duration_ms: 48},
    {timestamp_start: 1798286430, method: "GET", url: "https://status.example.test/status", status_code: 200, duration_ms: 22},
].map(flow => ({...flow, response: {headers: {"content-type": "application/json"}}}));
const routeWords = new Set(["api", "health", "status", "login", "logout", "metrics", "docs", "robots.txt", "v1", "v2"]);
const methods = new Set(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE"]);
const controls = Object.fromEntries([...document.querySelectorAll("[id]")].map(node => [node.id, node]));
const inputs = {audit: null, proxy: null};
const revisions = {audit: 0, proxy: 0};
const exactTime = new Intl.DateTimeFormat(undefined, {dateStyle: "medium", timeStyle: "medium"});
let events = [];
let cursor = -1;
let timer = null;
let serviceIndex = new Map();
let originTime = 0;

function capturedTime(value) {
    const time = typeof value === "number" ? value * 1000 : Date.parse(value);
    return Number.isFinite(time) && time > 0 && time <= 8.64e15 ? time : null;
}

function headerNames(headers) {
    const names = headers && typeof headers === "object" ? Object.keys(headers) : [];
    return names.filter(name => /^[a-z][a-z0-9-]{0,62}$/i.test(name))
        .slice(0, 30).map(name => name.toLowerCase() + ": [hidden]");
}

function flowEvent(flow) {
    const time = capturedTime(flow?.timestamp_start);
    if (time === null || typeof flow?.url !== "string") return null;
    let url;
    try {
        url = new URL(flow.url);
    } catch {
        return null;
    }
    if (!["http:", "https:"].includes(url.protocol)) return null;

    const path = url.pathname.split("/").map(segment => (
        !segment || routeWords.has(segment) ? segment : "…"
    )).join("/");
    const method = methods.has(flow.method) ? flow.method : "HTTP";
    const status = Number.isInteger(flow.status_code) && flow.status_code >= 100 && flow.status_code <= 599
        ? String(flow.status_code) : "No recorded status";
    const duration = Number.isFinite(flow.duration_ms) && flow.duration_ms >= 0
        ? `${Math.round(flow.duration_ms)} ms` : "";
    return {
        time,
        source: "KittyProxy",
        host: url.host,
        service: url.origin,
        protocol: url.protocol.slice(0, -1).toUpperCase(),
        title: `${method} ${path}`,
        detail: url.host,
        request: [`${method} ${path}${url.search ? "?[hidden]" : ""}`, ...headerNames(flow.request?.headers)],
        response: [[status, duration].filter(Boolean).join(" · "), ...headerNames(flow.response?.headers)],
    };
}

function auditEvent(row) {
    const time = capturedTime(row?.ts);
    if (time === null) return null;
    const label = value => typeof value === "string" && /^[a-z][a-z0-9_-]{0,39}$/i.test(value)
        ? value.replace(/[-_]/g, " ") : "";
    return {
        time,
        source: "KittyMission",
        title: label(row.kind) || (row.error_type ? "Error" : "Mission event"),
        detail: label(row.phase) || "Recorded audit event",
    };
}

function readCapture(text, kind) {
    if (kind === "proxy") {
        const rows = JSON.parse(text);
        if (!Array.isArray(rows)) throw Error("Choose a KittyProxy Export JSON file.");
        return rows.map(flowEvent).filter(Boolean);
    }
    return text.split(/\r?\n/).flatMap(line => {
        if (!line.trim()) return [];
        try {
            const event = auditEvent(JSON.parse(line));
            return event ? [event] : [];
        } catch {
            return [];
        }
    });
}

function elapsed(time) {
    const seconds = Math.max(0, Math.floor((time - originTime) / 1000));
    const minutes = Math.floor(seconds / 60);
    return `+${String(minutes).padStart(2, "0")}:${String(seconds % 60).padStart(2, "0")}`;
}

function jump(index) {
    cursor = Math.max(-1, Math.min(events.length - 1, index));
    render();
}

function setCapture() {
    pause();
    const loaded = Object.values(inputs).filter(Boolean);
    events = (loaded.length ? loaded.flatMap(file => file.events) : demoFlows.map(flowEvent))
        .sort((left, right) => left.time - right.time);
    originTime = events[0]?.time ?? 0;
    serviceIndex = new Map();
    events.forEach((event, index) => {
        if (event.service && !serviceIndex.has(event.service)) serviceIndex.set(event.service, index);
    });
    controls.source.textContent = loaded.length
        ? loaded.map(file => file.name).join(" · ")
        : "Demo capture · 3 recorded exchanges";
    controls.seek.max = events.length;
    jump(0);
}

function renderMap(event) {
    const visible = [];
    for (const [service, first] of serviceIndex) {
        if (first > cursor) break;
        visible.push([service, first]);
    }
    controls["service-count"].textContent = `${visible.length} observed`;
    controls["map-empty"].hidden = visible.length > 0;
    controls.services.replaceChildren(...visible.map(([service, first]) => {
        const item = document.createElement("li");
        const button = document.createElement("button");
        const host = document.createElement("strong");
        const protocol = document.createElement("span");
        host.textContent = events[first].host;
        protocol.textContent = events[first].protocol;
        button.append(protocol, host);
        button.setAttribute("aria-pressed", String(service === event?.service));
        button.addEventListener("click", () => select(first, button, controls.services));
        item.append(button);
        return item;
    }));
}

function select(index, button, container) {
    const itemIndex = Array.from(container.children).indexOf(button.parentElement);
    pause();
    jump(index);
    const replacement = container === controls.events
        ? container.querySelector('[aria-current="step"]')
        : container.children[itemIndex]?.querySelector("button");
    replacement?.focus();
}

function render() {
    const event = events[cursor];
    controls.seek.value = cursor + 1;
    controls.seek.setAttribute("aria-valuetext", event ? elapsed(event.time) : "Before first event");
    controls.position.textContent = `${event ? elapsed(event.time) : "Start"} · ${cursor + 1} / ${events.length}`;
    controls.prev.disabled = cursor === -1;
    controls.next.disabled = cursor === events.length - 1;
    controls["event-source"].textContent = event?.source ?? "";
    controls["event-time"].textContent = event ? exactTime.format(event.time) : "";
    controls["event-title"].textContent = event?.title ?? "Before the first event";
    controls["event-detail"].textContent = event?.detail ?? "Move the playhead to inspect an event.";
    controls["http-evidence"].hidden = !event?.request;
    controls.request.textContent = event?.request?.join("\n") ?? "";
    controls.response.textContent = event?.response?.join("\n") ?? "";
    renderMap(event);
    const start = Math.max(0, Math.min(cursor - 3, events.length - 7));
    controls.events.replaceChildren(...events.slice(start, start + 7).map((row, offset) => {
        const index = start + offset;
        const item = document.createElement("li");
        const button = document.createElement("button");
        const time = document.createElement("span");
        const title = document.createElement("strong");
        time.textContent = elapsed(row.time);
        title.textContent = row.title;
        button.append(time, title);
        if (index === cursor) button.setAttribute("aria-current", "step");
        button.addEventListener("click", () => select(index, button, controls.events));
        item.append(button);
        return item;
    }));
}

function pause() {
    window.clearTimeout(timer);
    timer = null;
    controls.play.textContent = "Play";
}

function playNext() {
    if (cursor >= events.length - 1) {
        pause();
        return;
    }
    const gap = cursor < 0 ? 0 : events[cursor + 1].time - events[cursor].time;
    timer = window.setTimeout(() => {
        jump(cursor + 1);
        playNext();
    }, Math.min(1500, Math.max(250, gap / 10)));
}

function announce(message) {
    controls.message.textContent = message;
    controls.message.hidden = !message;
}

for (const kind of Object.keys(inputs)) {
    controls[`${kind}-file`].addEventListener("change", async event => {
        const [file] = event.target.files;
        event.target.value = "";
        if (!file) return;
        const revision = ++revisions[kind];
        try {
            if (file.size > 30 * 1024 * 1024) throw Error("The capture exceeds 30 MB. Export a smaller selection.");
            const rows = readCapture(await file.text(), kind);
            if (revision !== revisions[kind]) return;
            if (!rows.length) throw Error("No usable timestamped events were found.");
            inputs[kind] = {name: file.name, events: rows};
            setCapture();
            announce(`${rows.length} events imported from ${file.name}.`);
        } catch (error) {
            if (revision === revisions[kind]) {
                announce(error instanceof SyntaxError ? "The KittyProxy file is not valid JSON." : error.message);
            }
        }
    });
}

controls.play.addEventListener("click", () => {
    if (timer !== null) {
        pause();
        return;
    }
    if (cursor === events.length - 1) jump(-1);
    controls.play.textContent = "Pause";
    playNext();
});
controls.prev.addEventListener("click", () => { pause(); jump(cursor - 1); });
controls.next.addEventListener("click", () => { pause(); jump(cursor + 1); });
controls.seek.addEventListener("input", () => { pause(); jump(Number(controls.seek.value) - 1); });
controls.demo.addEventListener("click", () => {
    for (const kind of Object.keys(inputs)) {
        revisions[kind]++;
        inputs[kind] = null;
    }
    announce("");
    setCapture();
});
setCapture();
