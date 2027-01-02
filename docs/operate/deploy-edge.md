# Relay and drain on Kubernetes

> One chart per side, usually in different clusters.

## Keys

Make them on a workstation with the release binaries; the images have no shell, and files they write belong to uid 65532. One directory per Secret:

```sh
mkdir relay-keys drain-keys
hopmail-drain keygen --out drain-keys/drain.key > relay-keys/drain.pub
hopmail-drain keygen --out recovery.key > relay-keys/recovery.pub  # keep recovery.key offline
hopmail-drain link-key --out drain-keys/link.key            # prints the relay's link.drain_key
hopmail-relay link-key --out relay-keys/link.key            # prints the drain's link.relay_key
hopmail-relay directory-key --out relay-keys/directory.key  # back it up apart from data_dir
cp relay-keys/drain.pub relay-keys/recovery.pub drain-keys/ # the drain's seal_recipients
kubectl create secret generic hopmail-keys --from-file=relay-keys        # relay's cluster
kubectl create secret generic hopmail-drain-keys --from-file=drain-keys  # drain's cluster
```

## Install

Write `relay.toml` and `drain.toml` from the charts' `ci/` examples, with those files under `/etc/hopmail/keys/`. `seal.recipients` and `seal_recipients` both list the two `.pub` files, so `expect_stanzas = 2`. `telemetry.listen` must use the chart's `metrics` port, which the probes use. Name the version while it's a pre-release; Helm skips those otherwise:

```sh
helm install mx oci://ghcr.io/hopmail/charts/hopmail-relay --version <version> --set-file config=relay.toml -f relay-values.yaml
helm install drain oci://ghcr.io/hopmail/charts/hopmail-drain --version <version> --set-file config=drain.toml -f drain-values.yaml
```

With Flux, copy the [relay](../../cluster/manifests/relay.yaml) and the [drain](../../cluster/manifests/drain.yaml), which deliver to hopmail-server. Each says at its top which Secrets it takes. Make those and the namespaces first, then set the version, the other side's link key, and everything under `example.org`. Limits are left at their [defaults](relay-config.md#relaylimits), which suit a public relay, and nothing is rolled back by itself. Our [test](../../CONTRIBUTING.md#a-whole-install-on-virtual-machines) installs the same two, and keeps its own settings in a file apart.

## Beside hopmail-server

It takes mail from the drain only over TLS with a [client certificate](drain.md#client-certificate):

1. Get a certificate whose name is the relay's `hostname`, from the CA in the server's `hopmail-service-ca`. With the CA that signed the server's own certificate as `ca.crt`, unless that's a public one:

   ```sh
   kubectl -n mail create secret generic hopmail-drain-tls --from-file=tls.crt --from-file=tls.key --from-file=ca.crt
   ```
2. Mount it through the drain's `volumes`, at `/etc/hopmail/tls`, and deliver to a name that the server's certificate is for:

   ```toml
   deliver = { lmtp = "mail.example.org:24", tls = true, ca = "/etc/hopmail/tls/ca.crt", cert = "/etc/hopmail/tls/tls.crt", key = "/etc/hopmail/tls/tls.key" }
   ```
3. Inside the cluster that name has to lead to the Service `<release>-server-internal`. In CoreDNS: `rewrite name exact mail.example.org hopmail-server-internal.mail.svc.cluster.local`.
4. Pass the deployment check (INB.25). Send what this prints to an address of yours, through the relay's port 25, and `edge status` says whether it passed:

   ```sh
   kubectl -n mail exec hopmail-server-0 -- hopmail-server edge check mx.example.org > check.eml
   ```

## What you get, and what you add

| | |
| --- | --- |
| **Relay** | A one-replica StatefulSet with `data_dir` on a volume |
| **SMTP** | A LoadBalancer, port 25, `externalTrafficPolicy: Local`, so SPF and rate limits see the client's address. Leave `proxy_protocol` unset then |
| **Link** | Its own UDP LoadBalancer, which may get another address |
| **SMTP certificate** | Mount its Secret through `volumes`; it reloads on change |
| **HTTPS** | No Ingress in the chart. Route `public_url`'s host and each `mta-sts.<domain>` to the relay's ClusterIP Service, port `api` |
| **Commands** | `kubectl exec <release>-relay-0 -- hopmail-relay user add …` |
| **Optional** | NetworkPolicy, ServiceMonitor, and [alerts](observe.md) |

Every value is documented in the charts: [relay](../../charts/hopmail-relay/values.yaml), [drain](../../charts/hopmail-drain/values.yaml).

<details><summary>Without a LoadBalancer</summary>

A TCP proxy on a node can take port 25 and forward with PROXY v2. Set `smtpService.type: ClusterIP` with a fixed `smtpService.clusterIP`, `relay.proxy_protocol.trusted` to the proxy's source address as the pod sees it, and limit `networkPolicy.ingress.smtp` to that address.

`hostPorts` binds a port on the node itself, with `hostIP` to keep the link on one interface, such as a private network that reaches the drain's site.

**On k3s**, take port 25 that way, with `smtpService.type: ClusterIP`. Its own load balancer also keeps the sender's address, but not while the relay's pod is being replaced, nor at an address of the node that isn't the Service's: SPF then judges the load balancer's.
</details>

---
<small>Related: [Deploy](deploy.md) · [Relay settings](relay-config.md) · [Drain](drain.md) · [DNS](dns.md)</small>
