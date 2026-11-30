#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
CHART="$ROOT/charts/kubecap"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

helm template kubecap "$CHART" --namespace kubecap-system \
  --set clickhouse.dsn=tcp://clickhouse.database.svc:9000 \
  --set ingress.enabled=true --set ingress.host=kubecap.example.com >"$TMP/external.yaml"
helm template kubecap "$CHART" --namespace kubecap-system \
  --set clickhouse.embedded.enabled=true --set agent.privileged=true >"$TMP/embedded.yaml"
helm template kubecap "$CHART" --namespace kubecap-system \
  --set clickhouse.dsn=tcp://clickhouse.database.svc:19000 \
  --set server.service.port=18080 --set server.adminPort=19090 --set agent.port=19443 >"$TMP/custom.yaml"

python3 - "$TMP/external.yaml" "$TMP/embedded.yaml" "$TMP/custom.yaml" <<'PY'
import sys
import yaml


def load(path):
    with open(path, encoding="utf-8") as stream:
        return [item for item in yaml.safe_load_all(stream) if item]


def one(objects, kind, name):
    matches = [item for item in objects if item.get("kind") == kind and item.get("metadata", {}).get("name") == name]
    assert len(matches) == 1, (kind, name, len(matches))
    return matches[0]


def container(pod, name):
    matches = [item for item in pod["spec"]["template"]["spec"]["containers"] if item["name"] == name]
    assert len(matches) == 1, (name, len(matches))
    return matches[0]


external = load(sys.argv[1])
embedded = load(sys.argv[2])
server = one(external, "Deployment", "kubecap-server")
assert server["spec"]["replicas"] == 1
server_container = container(server, "server")
assert server_container["resources"] == {
    "requests": {"cpu": "100m", "memory": "128Mi"},
    "limits": {"cpu": "1", "memory": "1Gi"},
}
server_env = {item["name"]: item for item in server_container["env"]}
assert server_env["INGEST_QUEUE_SIZE"]["value"] == "10000"
assert server_env["CLICKHOUSE_BATCH_SIZE"]["value"] == "5000"
assert server_env["CLICKHOUSE_BATCH_INTERVAL"]["value"] == "500ms"
assert server_env["CLICKHOUSE_METADATA_TTL"]["value"] == "168h"
assert server_env["CLICKHOUSE_RAW_TTL"]["value"] == "24h"
assert server_env["POD_IP"]["valueFrom"]["fieldRef"]["fieldPath"] == "status.podIP"
admin_port = [port for port in server_container["ports"] if port["name"] == "metrics"][0]
assert admin_port["containerPort"] == 9090
assert server["spec"]["template"]["spec"]["volumes"][0]["secret"]["optional"] is True

agent = one(external, "DaemonSet", "kubecap-agent")
agent_pod = agent["spec"]["template"]["spec"]
assert agent_pod["hostPID"] is True
assert agent_pod["nodeSelector"]["kubernetes.io/os"] == "linux"
agent_container = container(agent, "agent")
expected_caps = ["SYS_ADMIN", "SYS_PTRACE", "NET_RAW", "NET_ADMIN", "BPF", "PERFMON", "SYS_RESOURCE", "IPC_LOCK"]
assert agent_container["securityContext"]["capabilities"]["add"] == expected_caps
assert agent_container["securityContext"]["privileged"] is False
assert not any(item.get("hostPath", {}).get("path") == "/" for item in agent_pod.get("volumes", []))
secret_volumes = [item for item in agent_pod["volumes"] if item["name"] == "mtls"]
assert len(secret_volumes) == 1
items = {item["key"] for item in secret_volumes[0]["secret"]["items"]}
assert items == {"ca.crt", "tls.crt", "tls.key"}
assert secret_volumes[0]["secret"].get("optional", False) is False
assert not any(item.get("kind") == "Service" and item.get("metadata", {}).get("name") == "kubecap-agent" for item in external)

secret = one(external, "Secret", "kubecap-mtls")
assert not secret.get("data")
role = one(external, "Role", "kubecap-server-tls")
secret_rules = [rule for rule in role["rules"] if "secrets" in rule.get("resources", [])]
assert len(secret_rules) == 1
assert {"get", "create", "update"}.issubset(set(secret_rules[0]["verbs"]))
one(external, "RoleBinding", "kubecap-server-tls")
one(external, "ClusterRole", "kubecap-server")
one(external, "NetworkPolicy", "kubecap")
network_policy = one(external, "NetworkPolicy", "kubecap")
ingress_ports = {port["port"] for rule in network_policy["spec"]["ingress"] for port in rule.get("ports", [])}
assert {8080, 9090, 9443, 9000}.issubset(ingress_ports)
ingress = one(external, "Ingress", "kubecap-server")
assert ingress["spec"]["tls"][0]["hosts"] == ["kubecap.example.com"]
assert ingress["spec"]["tls"][0]["secretName"]
assert ingress["spec"]["rules"][0]["http"]["paths"][0]["backend"]["service"]["name"] == "kubecap-server"
assert not any(item.get("kind") == "StatefulSet" and item.get("metadata", {}).get("name") == "kubecap-clickhouse" for item in external)

clickhouse = one(embedded, "StatefulSet", "kubecap-clickhouse")
assert clickhouse["spec"]["replicas"] == 1
assert len(clickhouse["spec"]["volumeClaimTemplates"]) == 1
assert clickhouse["spec"]["volumeClaimTemplates"][0]["spec"]["resources"]["requests"]["storage"] == "20Gi"
assert one(embedded, "Service", "kubecap-clickhouse")["spec"]["clusterIP"] == "None"
privileged_agent = container(one(embedded, "DaemonSet", "kubecap-agent"), "agent")
assert privileged_agent["securityContext"]["privileged"] is True

custom = load(sys.argv[3])
custom_server = container(one(custom, "Deployment", "kubecap-server"), "server")
assert custom_server["args"] == ["--listen=:18080"]
custom_server_env = {item["name"]: item for item in custom_server["env"]}
assert custom_server_env["AGENT_PORT"]["value"] == "19443"
custom_agent = container(one(custom, "DaemonSet", "kubecap-agent"), "agent")
assert custom_agent["args"] == ["--listen=:19443"]
custom_policy = one(custom, "NetworkPolicy", "kubecap")
custom_ingress = {port["port"] for rule in custom_policy["spec"]["ingress"] for port in rule.get("ports", [])}
assert {18080, 19090, 19443}.issubset(custom_ingress)
custom_egress = {port["port"] for rule in custom_policy["spec"]["egress"] for port in rule.get("ports", [])}
assert 19000 in custom_egress
print("Helm render assertions passed")
PY

grep -q "single-replica" "$CHART/templates/NOTES.txt"
grep -q "not highly available" "$CHART/templates/NOTES.txt"
