"use strict";

const FORMAT = "kittysploit.kubernetes.network-policy.v1";
const DISALLOWED = "Blocked";
const ALLOWED = "Allowed";
const UNKNOWN = "Indeterminate";

function selectorMatches(selector, labels) {
    const labelsMatch = Object.entries(selector.matchLabels ?? {}).every(([key, value]) => labels[key] === value);
    return labelsMatch && (selector.matchExpressions ?? []).every(({key, operator, values}) => {
        const present = Object.hasOwn(labels, key);
        switch (operator) {
        case "In": return present && values.includes(labels[key]);
        case "NotIn": return !present || !values.includes(labels[key]);
        case "Exists": return present;
        case "DoesNotExist": return !present;
        default: throw new Error("Unrecognized label selector operator.");
        }
    });
}

function peerMatch(peer, pod, policy, namespaces) {
    if (peer.ipBlock) return UNKNOWN;
    if (peer.podSelector && !selectorMatches(peer.podSelector, pod.labels)) return DISALLOWED;
    if (peer.namespaceSelector) {
        const namespace = namespaces.get(pod.namespace);
        if (!namespace) return UNKNOWN;
        return selectorMatches(peer.namespaceSelector, namespace.labels) ? ALLOWED : DISALLOWED;
    }
    return !peer.podSelector || policy.namespace === pod.namespace ? ALLOWED : DISALLOWED;
}

function portMatches(rulePort, target, protocol, port) {
    const transport = rulePort.protocol ?? "TCP";
    if (transport !== protocol) return false;
    if (rulePort.port == null) return true;
    if (typeof rulePort.port === "number") {
        return port >= rulePort.port && port <= (rulePort.endPort ?? rulePort.port);
    }
    return target.ports.some(entry => entry.name === rulePort.port
        && (entry.protocol ?? "TCP") === protocol && entry.containerPort === port);
}

function policyTypes(spec) {
    if (spec.policyTypes?.length) return spec.policyTypes;
    return spec.egress?.length ? ["Ingress", "Egress"] : ["Ingress"];
}

function verdict(state, reason) {
    return {state, reason};
}

function direction(model, directionName, source, target, protocol, port, removed) {
    const ingress = directionName === "ingress";
    const subject = ingress ? target : source;
    const peer = ingress ? source : target;
    const type = ingress ? "Ingress" : "Egress";
    const relevant = (model.policiesByNamespace.get(subject.namespace) ?? []).filter(policy =>
        policy.types.includes(type) && selectorMatches(policy.spec.podSelector, subject.labels)
    );
    if (!relevant.length) return verdict(ALLOWED, `No selecting ${type.toLowerCase()} policy.`);

    let uncertain = false;
    for (const policy of relevant) {
        for (const [index, rule] of (policy.spec[directionName] ?? []).entries()) {
            if (removed?.policy === policy.id && removed.direction === directionName && removed.index === index) continue;
            if (rule.ports?.length && !rule.ports.some(entry => portMatches(entry, target, protocol, port))) continue;
            const peers = rule[ingress ? "from" : "to"] ?? [];
            const matches = peers.map(entry => peerMatch(entry, peer, policy, model.namespaces));
            if (!peers.length || matches.includes(ALLOWED)) {
                return verdict(ALLOWED, `${policy.id} · rule ${index + 1}`);
            }
            uncertain ||= matches.includes(UNKNOWN);
        }
    }
    return uncertain
        ? verdict(UNKNOWN, "An applicable IP block or missing namespace labels prevent a conclusion.")
        : verdict(DISALLOWED, `${relevant.length} selecting policies, no matching allow rule.`);
}

function evaluate(model, source, target, protocol, port, removed = null) {
    if (source.hostNetwork || target.hostNetwork) {
        const result = verdict(UNKNOWN, "hostNetwork behavior depends on the network plugin.");
        return {state: UNKNOWN, egress: result, ingress: result};
    }
    const egress = direction(model, "egress", source, target, protocol, port, removed);
    const ingress = direction(model, "ingress", source, target, protocol, port, removed);
    const states = [egress.state, ingress.state];
    const state = states.includes(DISALLOWED) ? DISALLOWED : states.includes(UNKNOWN) ? UNKNOWN : ALLOWED;
    return {state, egress, ingress};
}

function validSelector(selector) {
    return selector && typeof selector === "object" && !Array.isArray(selector)
        && (selector.matchLabels == null || (
            typeof selector.matchLabels === "object" && !Array.isArray(selector.matchLabels)))
        && (selector.matchExpressions == null || (
            Array.isArray(selector.matchExpressions) && selector.matchExpressions.every(expression =>
                expression && typeof expression.key === "string" && (
                    ["Exists", "DoesNotExist"].includes(expression.operator)
                    || (["In", "NotIn"].includes(expression.operator) && Array.isArray(expression.values))
                )
            )
        ));
}

function validRules(rules, peerKey) {
    return rules == null || (Array.isArray(rules) && rules.every(rule => rule
        && (rule.ports == null || (Array.isArray(rule.ports) && rule.ports.every(port => port && typeof port === "object")))
        && (rule[peerKey] == null || (Array.isArray(rule[peerKey]) && rule[peerKey].every(peer => peer
            && typeof peer === "object"
            && (peer.podSelector == null || validSelector(peer.podSelector))
            && (peer.namespaceSelector == null || validSelector(peer.namespaceSelector))
        )))
    ));
}

function indexSnapshot(data) {
    if (data?.format !== FORMAT || !["namespaces", "pods", "policies"].every(key => Array.isArray(data[key]))) {
        throw new Error("Choose a Kubernetes Network Policy Snapshot JSON file.");
    }
    const byId = new Map();
    const namespaces = new Map();
    const policiesByNamespace = new Map();
    for (const namespace of data.namespaces) {
        if (typeof namespace?.name !== "string" || namespaces.has(namespace.name)) throw new Error("Invalid namespace list.");
        namespaces.set(namespace.name, {...namespace, labels: Object.assign(Object.create(null), namespace.labels)});
    }
    for (const pod of data.pods) {
        if (typeof pod?.name !== "string" || !namespaces.has(pod.namespace) || !Array.isArray(pod.ports)
            || !pod.ports.every(port => port && typeof port.name === "string")) {
            throw new Error("The snapshot has a pod without its namespace or ports.");
        }
        const id = `${pod.namespace}/${pod.name}`;
        if (byId.has(id)) throw new Error("The snapshot contains duplicate pods.");
        byId.set(id, {...pod, id, labels: Object.assign(Object.create(null), pod.labels)});
    }
    if (!byId.size) throw new Error("The snapshot contains no pods.");
    const policies = new Map();
    for (const policy of data.policies) {
        const spec = policy?.spec;
        if (typeof policy?.name !== "string" || !namespaces.has(policy.namespace) || !validSelector(spec?.podSelector)
            || (spec.policyTypes != null && !Array.isArray(spec.policyTypes))
            || !validRules(spec.ingress, "from") || !validRules(spec.egress, "to")) {
            throw new Error("The snapshot has an incomplete NetworkPolicy.");
        }
        const id = `${policy.namespace}/${policy.name}`;
        if (policies.has(id)) throw new Error("The snapshot contains duplicate policies.");
        const entry = {...policy, id, types: policyTypes(policy.spec)};
        policies.set(id, entry);
        if (!policiesByNamespace.has(policy.namespace)) policiesByNamespace.set(policy.namespace, []);
        policiesByNamespace.get(policy.namespace).push(entry);
    }
    return {namespaces, pods: byId, policies, policiesByNamespace};
}
