import os
os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "attacks"))
import glob, yaml, copy
BB="docker.io/library/busybox:1.36@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662"
class D(yaml.SafeDumper):
    def ignore_aliases(self, data): return True
def dump(docs, header):
    return header + "---\n".join(yaml.dump(d, Dumper=D, sort_keys=False, allow_unicode=True, default_flow_style=False, indent=2) for d in docs)

def hard_c(name="c", **sc):
    base={"readOnlyRootFilesystem":True,"allowPrivilegeEscalation":False,"capabilities":{"drop":["ALL"]}}
    base.update(sc)
    return {"name":name,"image":BB,"securityContext":base}
def pod(name, ns="lab", containers=None, labels=None, **spec):
    p={"apiVersion":"v1","kind":"Pod","metadata":{"name":name,"namespace":ns}}
    if labels: p["metadata"]["labels"]=labels
    p["spec"]={}
    p["spec"].update(spec)
    p["spec"]["containers"]=containers if containers is not None else [{"name":"c","image":BB}]
    return p
POD_SEC={"runAsNonRoot":True,"runAsUser":10001}
def okpod(name, ns="lab", **kw):
    return pod(name, ns, containers=[hard_c()], securityContext=POD_SEC, automountServiceAccountToken=False, **kw)

def write(n, docs, tests, header, pol):
    d=glob.glob(f"{n}-*")[0]
    open(f"{d}/tests/resources.yaml","w").write(dump(docs, header))
    res=[]
    for polname, fails, passes, *rest in tests:
        if rest and rest[0]: res.append({"policy":polname,"isValidatingPolicy":True,"resources":rest[0],"result":"skip"})
        if fails: res.append({"policy":polname,"isValidatingPolicy":True,"resources":fails,"result":"fail"})
        if passes: res.append({"policy":polname,"isValidatingPolicy":True,"resources":passes,"result":"pass"})
    t={"apiVersion":"cli.kyverno.io/v1alpha1","kind":"Test","metadata":{"name":f"lab-{n}"},"policies":pol,"resources":["resources.yaml"],"results":res}
    open(f"{d}/tests/kyverno-test.yaml","w").write(open(f"{d}/tests/kyverno-test.yaml").read().split("apiVersion:")[0] + yaml.dump(t, Dumper=D, sort_keys=False, default_flow_style=False, width=100))
    return sum(len(r["resources"]) for r in res)

H="# Сгенерировано из описания тестов: по одному плохому ресурсу на каждую проверку (validations).\n# Плохой ресурс нарушает только одну проверку, чтобы опечатка в одной из них не пряталась за другой.\n"
total=0
# ---- 01
priv={"securityContext":{"privileged":True}}
docs=[
 pod("bad-privileged", containers=[{"name":"c","image":BB,**priv}]),
 pod("bad-privileged-init", initContainers=[{"name":"i","image":BB,**priv}]),
 pod("bad-privileged-ephemeral", ephemeralContainers=[{"name":"dbg","image":BB,**priv}]),
 pod("bad-hostpath", volumes=[{"name":"h","hostPath":{"path":"/","type":"Directory"}}]),
 pod("bad-hostpid", hostPID=True), pod("bad-hostipc", hostIPC=True), pod("bad-hostnetwork", hostNetwork=True),
 pod("debug-tools", hostPID=True, containers=[{"name":"tools","image":BB,**priv,"volumeMounts":[{"name":"host-root","mountPath":"/host"}]}], volumes=[{"name":"host-root","hostPath":{"path":"/","type":"Directory"}}]),
 pod("safe-tools", containers=[{"name":"c","image":BB,"securityContext":{"privileged":False}}]),
 pod("safe-tools-plain"),
]
total+=write("01",docs,[("lab-01-disallow-privileged-hostpath",["bad-privileged","bad-privileged-init","bad-privileged-ephemeral","bad-hostpath","bad-hostpid","bad-hostipc","bad-hostnetwork","debug-tools"],["safe-tools","safe-tools-plain"])],H,["../policy.yaml"])
# ---- 02
tokvol={"name":"tok","projected":{"sources":[{"serviceAccountToken":{"path":"token","expirationSeconds":3600}}]}}
docs=[
 pod("bad-default"),
 pod("bad-automount-true", automountServiceAccountToken=True),
 pod("bad-projected-token", automountServiceAccountToken=False, volumes=[tokvol]),
 pod("bad-label-false", labels={"lab/allow-sa-token":"false"}),
 pod("ok-automount-false", automountServiceAccountToken=False),
 pod("ok-label-allowed", labels={"lab/allow-sa-token":"true"}),
]
total+=write("02",docs,[("lab-02-require-no-automount-sa-token",["bad-default","bad-automount-true","bad-projected-token","bad-label-false"],["ok-automount-false","ok-label-allowed"])],H,["../policy.yaml"])
# ---- 03b
sec={"valueFrom":{"secretKeyRef":{"name":"s","key":"k"}}}
docs=[
 pod("bad-env", "lab-prod", containers=[{"name":"c","image":BB,"env":[{"name":"API_KEY",**sec}]}]),
 pod("bad-envfrom", "lab-prod", containers=[{"name":"c","image":BB,"envFrom":[{"secretRef":{"name":"s"}}]}]),
 pod("bad-init-env", "lab-prod", initContainers=[{"name":"i","image":BB,"env":[{"name":"API_KEY",**sec}]}]),
 pod("bad-init-envfrom", "lab-prod", initContainers=[{"name":"i","image":BB,"envFrom":[{"secretRef":{"name":"s"}}]}]),
 pod("bad-ephemeral-env", "lab-prod", ephemeralContainers=[{"name":"dbg","image":BB,"env":[{"name":"API_KEY",**sec}]}]),
 pod("ok-volume", "lab-prod", containers=[{"name":"c","image":BB,"volumeMounts":[{"name":"s","mountPath":"/etc/app-secrets","readOnly":True}]}], volumes=[{"name":"s","secret":{"secretName":"s"}}]),
 pod("ok-plain-env", "lab-prod", containers=[{"name":"c","image":BB,"env":[{"name":"LOG_LEVEL","value":"info"}],"envFrom":[{"configMapRef":{"name":"cfg"}}]}]),
]
total+=write("03",docs,[("lab-03b-no-secrets-in-env",["bad-env","bad-envfrom","bad-init-env","bad-init-envfrom","bad-ephemeral-env"],["ok-volume","ok-plain-env"])],
 "# Проверяется политика 03b (секреты в env). Политика запрета exec и debug (policy.yaml) работает\n# на подресурсах pods/exec и pods/ephemeralcontainers, которые Kyverno CLI не вычисляет,\n# поэтому она проверяется только вживую в make verify N=03.\n"+H,["../policy-no-secret-env.yaml"])
# ---- 04
def binding(kind,name,subjects,role,ns=None):
    m={"name":name}
    if ns: m["namespace"]=ns
    return {"apiVersion":"rbac.authorization.k8s.io/v1","kind":kind,"metadata":m,"subjects":subjects,"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"ClusterRole","name":role}}
SA={"kind":"ServiceAccount","name":"ci-runner","namespace":"lab"}
def grp(n): return {"kind":"Group","name":n,"apiGroup":"rbac.authorization.k8s.io"}
def usr(n): return {"kind":"User","name":n,"apiGroup":"rbac.authorization.k8s.io"}
def crole(kind,name,rules,ns=None):
    m={"name":name}
    if ns: m["namespace"]=ns
    return {"apiVersion":"rbac.authorization.k8s.io/v1","kind":kind,"metadata":m,"rules":rules}
def rule(verbs,res=["deployments"],groups=["apps"]): return {"apiGroups":groups,"resources":res,"verbs":verbs}
docs=[
 binding("ClusterRoleBinding","bad-sa-cluster-admin",[SA],"cluster-admin"),
 binding("ClusterRoleBinding","bad-group-sa-cluster-admin",[grp("system:serviceaccounts:lab")],"cluster-admin"),
 binding("ClusterRoleBinding","bad-user-cluster-admin",[usr("alice")],"cluster-admin"),
 binding("ClusterRoleBinding","bad-user-named-like-admin-group",[usr("platform-admins")],"cluster-admin"),
 binding("ClusterRoleBinding","bad-mixed-cluster-admin",[grp("platform-admins"),SA],"cluster-admin"),
 binding("RoleBinding","bad-rolebinding-sa-cluster-admin",[SA],"cluster-admin","lab"),
 binding("ClusterRoleBinding","bad-authenticated-edit",[grp("system:authenticated")],"edit"),
 binding("ClusterRoleBinding","bad-unauthenticated-view",[grp("system:unauthenticated")],"view"),
 binding("ClusterRoleBinding","bad-serviceaccounts-edit",[grp("system:serviceaccounts")],"edit"),
 binding("ClusterRoleBinding","ok-sa-view",[SA],"view"),
 binding("ClusterRoleBinding","ok-user-view",[usr("alice")],"view"),
 binding("ClusterRoleBinding","ok-admins-group",[grp("platform-admins")],"cluster-admin"),
 binding("ClusterRoleBinding","ok-masters-group",[grp("system:masters")],"cluster-admin"),
 binding("ClusterRoleBinding","ok-authenticated-system-role",[grp("system:authenticated")],"system:basic-user"),
 crole("ClusterRole","bad-cr-bind",[rule(["get"]),{"apiGroups":["rbac.authorization.k8s.io"],"resources":["clusterroles"],"verbs":["bind"]}]),
 crole("ClusterRole","bad-cr-escalate",[{"apiGroups":["rbac.authorization.k8s.io"],"resources":["clusterroles"],"verbs":["escalate"]}]),
 crole("ClusterRole","bad-cr-impersonate",[{"apiGroups":[""],"resources":["users"],"verbs":["impersonate"]}]),
 crole("ClusterRole","bad-cr-wildcard-verb",[rule(["*"])]),
 crole("ClusterRole","bad-cr-wildcard-resource",[rule(["get"],["*"])]),
 crole("Role","bad-role-escalate",[{"apiGroups":["rbac.authorization.k8s.io"],"resources":["roles"],"verbs":["escalate"]}],"lab"),
 crole("Role","bad-role-wildcard-verb",[rule(["*"])],"lab"),
 crole("ClusterRole","ok-cr-safe",[rule(["get","list","create","update"])]),
 crole("ClusterRole","ok-cr-system-skipped",[{"apiGroups":["rbac.authorization.k8s.io"],"resources":["clusterroles"],"verbs":["bind"]}]),
 crole("Role","ok-role-safe",[rule(["get","list"])],"lab"),
]
docs[-2]["metadata"]["name"]="system:lab-controller"
total+=write("04",docs,[
 ("lab-04a-deny-cluster-admin-to-sa",["bad-sa-cluster-admin","bad-group-sa-cluster-admin","bad-user-cluster-admin","bad-user-named-like-admin-group","bad-mixed-cluster-admin","bad-rolebinding-sa-cluster-admin","bad-authenticated-edit","bad-unauthenticated-view","bad-serviceaccounts-edit"],["ok-sa-view","ok-user-view","ok-admins-group","ok-masters-group","ok-authenticated-system-role"]),
 ("lab-04b-no-privesc-verbs-in-clusterrole",["bad-cr-bind","bad-cr-escalate","bad-cr-impersonate","bad-cr-wildcard-verb","bad-cr-wildcard-resource","bad-role-escalate","bad-role-wildcard-verb"],["ok-cr-safe","ok-role-safe"],["system:lab-controller"])],
 H,["../policy.yaml","../policy-clusterrole.yaml"])
# ---- 05
def c(**sc): 
    base={"readOnlyRootFilesystem":True,"allowPrivilegeEscalation":False,"capabilities":{"drop":["ALL"]}}; base.update(sc); return base
def wk(name, ctr=None, **spec):
    ctr = ctr or {"name":"c","image":BB,"securityContext":c()}
    return pod(name, containers=[ctr], securityContext=POD_SEC, **spec)
docs=[
 wk("bad-rootfs-writable",{"name":"c","image":BB,"securityContext":c(readOnlyRootFilesystem=False)}),
 wk("bad-rootfs-unset",{"name":"c","image":BB,"securityContext":{"allowPrivilegeEscalation":False,"capabilities":{"drop":["ALL"]}}}),
 pod("bad-root", containers=[{"name":"c","image":BB,"securityContext":c()}]),
 wk("bad-caps-not-all",{"name":"c","image":BB,"securityContext":c(capabilities={"drop":["NET_RAW"]})}),
 wk("bad-privesc",{"name":"c","image":BB,"securityContext":c(allowPrivilegeEscalation=True)}),
 wk("bad-init-weak", initContainers=[{"name":"i","image":BB}]),
 wk("bad-ephemeral-weak", ephemeralContainers=[{"name":"dbg","image":BB}]),
 pod("miner-sim", containers=[{"name":"worker","image":BB,"command":["sleep","3600"]}]),
 wk("ok-hardened"),
 pod("ok-container-level-nonroot", containers=[{"name":"c","image":BB,"securityContext":c(runAsNonRoot=True)}]),
 # --- 05b
 wk("bad-registry",{"name":"c","image":"quay.io/evil/xmrig:1.0","securityContext":c()}),
 wk("bad-short-name",{"name":"c","image":"busybox:1.36","securityContext":c()}),
 wk("bad-latest",{"name":"c","image":"docker.io/library/busybox:latest","securityContext":c()}),
 wk("bad-no-tag",{"name":"c","image":"docker.io/library/busybox","securityContext":c()}),
 wk("bad-init-registry", initContainers=[{"name":"i","image":"quay.io/evil/x:1","securityContext":c()}]),
 wk("bad-ephemeral-registry", ephemeralContainers=[{"name":"dbg","image":"quay.io/evil/x:1","securityContext":c()}]),
 wk("ok-library-tag",{"name":"c","image":"docker.io/library/busybox:1.36","securityContext":c()}),
 wk("ok-k8s-registry",{"name":"c","image":"registry.k8s.io/pause:3.10","securityContext":c()}),
 wk("ok-digest-ghcr",{"name":"c","image":"ghcr.io/aidarshakirovr/tool@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","securityContext":c()}),
 wk("ok-tag-and-digest"),
]
# 05a: container hardened for all b-cases (the bad-*registry/short/latest/no-tag are hardened -> pass 05a)
a_fail=["bad-rootfs-writable","bad-rootfs-unset","bad-root","bad-caps-not-all","bad-privesc","bad-init-weak","bad-ephemeral-weak","miner-sim"]
a_pass=["ok-hardened","ok-container-level-nonroot","bad-registry","bad-short-name","ok-library-tag","ok-k8s-registry","ok-digest-ghcr","ok-tag-and-digest"]
b_fail=["bad-registry","bad-short-name","bad-latest","bad-no-tag","bad-init-registry","bad-ephemeral-registry"]
b_pass=["ok-library-tag","ok-k8s-registry","ok-digest-ghcr","ok-tag-and-digest","ok-hardened","miner-sim","bad-rootfs-writable","bad-privesc"]
total+=write("05",docs,[("lab-05a-require-hardened-container",a_fail,a_pass),("lab-05b-trusted-registries-only",b_fail,b_pass)],H,["../policy.yaml","../policy-registry.yaml"])
print("total test cases",total)
