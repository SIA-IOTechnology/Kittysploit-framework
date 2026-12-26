"use strict";

const ui = Object.fromEntries([...document.querySelectorAll("[id]")].map(node => [node.id, node]));
const demoPod = (namespace, name, role) => ({namespace, name, labels: {role}, ports: []});
const demo = {
    format: FORMAT,
    namespaces: [{name: "prod", labels: {tier: "production"}}, {name: "platform", labels: {tier: "platform"}}],
    pods: [
        demoPod("prod", "frontend", "frontend"),
        demoPod("prod", "api", "app"),
        demoPod("prod", "billing", "app"),
        demoPod("prod", "archive", "storage"),
        demoPod("platform", "metrics", "monitor"),
    ],
    policies: [{
        namespace: "prod",
        name: "frontend-egress",
        spec: {
            podSelector: {matchLabels: {role: "frontend"}},
            policyTypes: ["Egress"],
            egress: [
                {to: [{podSelector: {matchLabels: {role: "app"}}}], ports: [{port: 443}]},
                {to: [{namespaceSelector: {matchLabels: {tier: "platform"}}}], ports: [{port: 443}]},
            ],
        },
    }],
};

let model;
let removed = null;
let selectedTarget = null;
let importRevision = 0;

function showMessage(message) {
    ui.message.textContent = message;
    ui.message.hidden = !message;
}

function options(select, choices) {
    select.replaceChildren(...choices.map(([value, name]) => new Option(name, value)));
    select.disabled = !choices.length;
}

function updateSource() {
    const choices = [...model.pods.values()].filter(pod => pod.namespace === ui.namespace.value);
    options(ui.source, choices.map(pod => [pod.id, pod.name]));
}

function updateRules() {
    const policy = model.policies.get(ui.policy.value);
    const choices = ["ingress", "egress"].flatMap(direction => (
        (policy?.spec[direction] ?? []).map((rule, index) => {
            const names = (rule.ports ?? []).map(entry => `${entry.protocol ?? "TCP"}/${entry.port ?? "*"}`);
            return [`${direction}:${index}`, `${direction} rule ${index + 1} · ${names.join(", ") || "all ports"}`];
        })
    ));
    options(ui.rule, choices);
    ui.simulate.disabled = !choices.length;
}

function setModel(next, name) {
    model = next;
    removed = null;
    selectedTarget = null;
    ui["snapshot-name"].textContent = name;
    const namespaces = [...new Set([...model.pods.values()].map(pod => pod.namespace))];
    options(ui.namespace, namespaces.map(namespace => [namespace, namespace]));
    updateSource();
    const policies = [...model.policies.values()].filter(policy =>
        policy.spec.ingress?.length || policy.spec.egress?.length
    );
    options(ui.policy, policies.map(policy => [policy.id, policy.id]));
    updateRules();
    render();
}

function detailFor(row) {
    ui.detail.replaceChildren();
    if (!row) {
        ui.detail.textContent = "Select a destination pod.";
        return;
    }
    const heading = document.createElement("h3");
    heading.textContent = row.target.id;
    const checks = document.createElement("dl");
    for (const [label, result] of [["Source egress", row.after.egress], ["Destination ingress", row.after.ingress]]) {
        const key = document.createElement("dt");
        key.textContent = `${label} · ${result.state}`;
        const reason = document.createElement("dd");
        reason.textContent = result.reason;
        checks.append(key, reason);
    }
    ui.detail.append(heading, checks);
}

function render() {
    const source = model.pods.get(ui.source.value);
    ui.anchor.textContent = source.id;
    ui.simulate.setAttribute("aria-pressed", String(Boolean(removed)));
    ui.restore.hidden = !removed;
    ui.impact.textContent = "";
    if (!ui.port.checkValidity()) {
        ui.destinations.replaceChildren();
        ui.counts.textContent = "";
        ui["map-note"].textContent = "Enter a destination port from 1 to 65535.";
        ui["map-note"].hidden = false;
        detailFor(null);
        return;
    }
    const port = ui.port.valueAsNumber;
    const protocol = ui.protocol.value;
    const rows = [...model.pods.values()].filter(target => target.id !== source.id).map(target => {
        const before = evaluate(model, source, target, protocol, port);
        const after = removed ? evaluate(model, source, target, protocol, port, removed) : before;
        return {target, before, after, changed: before.state !== after.state};
    });
    const allowed = rows.filter(row => row.after.state === ALLOWED).length;
    const unknown = rows.filter(row => row.after.state === UNKNOWN).length;
    ui.counts.textContent = `${allowed} allowed · ${rows.length - allowed - unknown} blocked · ${unknown} indeterminate`;
    if (removed) {
        const affected = rows.filter(row => row.changed).length;
        ui.impact.textContent = `${affected} of ${rows.length} connections changed for ${protocol}/${port}.`;
    }
    rows.sort((a, b) => Number(b.changed) - Number(a.changed) || a.target.id.localeCompare(b.target.id));
    const visible = rows.slice(0, 120);
    if (!visible.some(row => row.target.id === selectedTarget)) selectedTarget = visible[0]?.target.id;
    ui["map-note"].hidden = rows.length > 0 && rows.length === visible.length;
    ui["map-note"].textContent = rows.length
        ? `Showing ${visible.length} of ${rows.length} destinations. Changed connections appear first.`
        : "This snapshot contains no other pods.";
    ui.destinations.replaceChildren(...visible.map(row => {
        const item = document.createElement("li");
        item.dataset.state = row.after.state;
        item.dataset.changed = row.changed;
        const button = document.createElement("button");
        button.type = "button";
        const name = document.createElement("strong");
        name.textContent = row.target.id;
        const state = document.createElement("span");
        state.textContent = row.changed ? `${row.before.state} → ${row.after.state}` : row.after.state;
        button.append(name, state);
        button.setAttribute("aria-pressed", String(row.target.id === selectedTarget));
        button.addEventListener("click", () => {
            ui.destinations.querySelector('[aria-pressed="true"]')?.setAttribute("aria-pressed", "false");
            button.setAttribute("aria-pressed", "true");
            selectedTarget = row.target.id;
            detailFor(row);
        });
        item.append(button);
        return item;
    }));
    detailFor(visible.find(row => row.target.id === selectedTarget));
}

function restoreRule() {
    removed = null;
    render();
}

ui.namespace.addEventListener("change", () => { updateSource(); render(); });
ui.source.addEventListener("change", render);
ui.protocol.addEventListener("change", render);
ui.port.addEventListener("input", render);
ui.policy.addEventListener("change", () => { updateRules(); restoreRule(); });
ui.rule.addEventListener("change", restoreRule);
ui.restore.addEventListener("click", restoreRule);
ui.simulate.addEventListener("click", () => {
    const [direction, index] = ui.rule.value.split(":");
    removed = {policy: ui.policy.value, direction, index: Number(index)};
    render();
});
ui.demo.addEventListener("click", () => {
    importRevision++;
    ui.port.value = 443;
    ui.protocol.value = "TCP";
    showMessage("");
    setModel(indexSnapshot(demo), "Demo snapshot · 5 pods");
});
ui.snapshot.addEventListener("change", async () => {
    const [file] = ui.snapshot.files;
    ui.snapshot.value = "";
    if (!file) return;
    const revision = ++importRevision;
    try {
        if (file.size > 20 * 1024 * 1024) throw new Error("The snapshot exceeds 20 MB.");
        const data = JSON.parse((await file.text()).replace(/^\uFEFF/, ""));
        if (revision !== importRevision) return;
        const next = indexSnapshot(data);
        setModel(next, file.name);
        showMessage("");
    } catch (error) {
        if (revision === importRevision) showMessage(error.message);
    }
});
setModel(indexSnapshot(demo), "Demo snapshot · 5 pods");
