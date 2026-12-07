# Architecture Decisions

Architecture decisions for the `jomrr.samba` collection.

---

## Container Runtime

### Context

The collection is developed on Fedora with rootless Podman; Docker is not used.
There are two test worlds: `ansible-test` (sanity/units) against the official
test container image, and Molecule (integration) against the stock upstream
distribution images.

### Decision

`ansible-test` runs against Podman with Python target 3.12. On this host
`docker` is real Moby, so the Podman engine is selected explicitly via
`ANSIBLE_TEST_PREFER_PODMAN=1`:

```bash
ANSIBLE_TEST_PREFER_PODMAN=1 ansible-test sanity --docker --python 3.12
ANSIBLE_TEST_PREFER_PODMAN=1 ansible-test units  --docker --python 3.12
```

Molecule uses the rootless `podman` driver against the stock distribution
images (`debian:stable`, `fedora:latest`, `opensuse/tumbleweed:latest`,
`ubuntu:latest`), referenced rather than built or modified.

The DC containers do NOT run systemd. systemd-as-PID1 in a container consumes
~12 inotify instances each (`fs.inotify.max_user_instances` defaults to 128),
so a four-distro matrix alongside other containers exhausts the budget and the
later DCs fail to boot. Instead each container's PID1 is a trivial keep-alive
and Samba is started as a plain daemon (`samba --daemon`) from `prepare.yml`.
The modules only need a local `SamDB` connection, so no network service is
required for them. The DC runs `--privileged` (acceptable for a throwaway test
fixture) so Samba can write native `security.NTACL` xattrs.

### Known friction (rootless Podman) and how it is handled

- **idmap xid range**: Samba's default s4 idmap range (3,000,000-4,000,000)
  lies outside the rootless subordinate-id map (~65536 ids); the sysvol chown
  during the DC self-join then hits an unmappable xid and Samba panics.
  `prepare.yml` rewrites `/usr/share/samba/setup/idmap_init.ldif` to a low
  range (10000-60000) before provisioning.
- **tmpfs state**: `/var/lib/samba` is a per-run tmpfs in the container's own
  mount namespace, where native `security.NTACL` xattrs are writable and each
  run gets a clean domain.
- **python bootstrap**: the stock base images ship no python3; `prepare.yml`
  installs it via `raw` (the podman connection has no shell wrapper, so the
  command runs through an explicit `/bin/sh -c`) before gathering facts.
- **distro deltas** (handled via `os_family` vars, not per-distro task forks):
  the AD DC daemon and provision data are split into separate packages on
  Debian/Ubuntu (`samba-ad-dc`, `samba-ad-provision`, `samba-dsdb-modules`,
  `samba-vfs-modules`); openSUSE needs `samba-tool`, `samba-python3` and
  `python3xx-cryptography` explicitly; readiness is gated on a local
  `samba-tool user list` (one samba-tool build rejects an explicit
  `127.0.0.1`).
- **openSUSE MIT KDC**: openSUSE builds samba against the MIT Kerberos KDC, so
  the `samba` AD DC daemon execs `/usr/sbin/krb5kdc`; without `krb5-server` that
  child fails and `samba_terminate` takes the whole daemon down. The local LDB
  still answers (so the `user list` gate passes), which is why a second readiness
  gate queries the DNS RPC (`samba-tool dns`) - it surfaces this and any other
  failed daemon child fast. `krb5-server` and `samba-winbind` are therefore in
  the openSUSE package set. The other distros use the in-tree Heimdal KDC.

### Consequences

- The first gate before any module code is that the empty skeleton passes
  `ANSIBLE_TEST_PREFER_PODMAN=1 ansible-test sanity --docker --python 3.12`.
- Runtime quirks are documented here as they appear, not hardcoded elsewhere,
  because they change with Podman/distro versions.

---

## Samba Backend and Import Encapsulation

### Context

The modules talk to a Samba AD DC to manage users, groups, OUs, and DNS. Two
approaches exist: the native Python bindings (`samba.samdb.SamDB`,
`samba.dcerpc`) or a subprocess wrapper around `samba-tool`.

### Decision

Native Python bindings.

### Rationale

- Clean current/desired-state diffing via LDB searches instead of parsing CLI
  output. This is the basis for correct idempotency and check mode.
- No subprocess overhead, no fragile output parsing, no `changed_when`
  acrobatics around `command:`.
- Because the DC runs in the same Molecule container (see DC topology), the
  python3-samba version always matches the DC version, eliminating the classic
  bindings risk of a version mismatch.

### Trade-off

- `import samba` does not exist in the ansible-test sanity container. This
  creates the central tension with the "no ignore list" rule.

### Follow-on decision (import encapsulation)

`plugins/module_utils/samba_conn.py` never imports `samba` at module level.

- Existence check via `importlib.util.find_spec("samba")`: binds no symbol, so
  no unused-import / F401.
- Real imports via `importlib.import_module(...)` inside the function that needs
  them: ordinary function calls, so no `import-outside-toplevel`.
- If the binding is missing at runtime: `fail_json` with `missing_required_lib`.

This keeps the sanity phase green without touching a lint rule or adding an
ignore entry. The pattern is mandatory for every code path that touches
`samba`.

---

## DC Test Topology

### Context

The integration/idempotency tests need a running Samba AD DC. Options: provision
the DC inside the Molecule container, or run a separate DC as a sidecar / pod
member.

### Decision

The Samba AD DC runs inside the Molecule container itself, provisioned per
scenario and started as a plain `samba --daemon` (see Container Runtime for why
not systemd).

### Rationale

- Follows directly from the Samba backend decision: the DC and python3-samba are
  the same installation in the same container, so there is no version mismatch
  between bindings and DC.
- Simpler topology for idempotency verification: no network setup between the
  test runner and a separate DC; the modules talk to the local `SamDB`.

### Open provisioning points (solved in prepare.yml, not worked around)

- `samba-tool domain provision` needs a correct FQDN/hostname (set in
  `/etc/hosts`, written with `unsafe_writes` because it is a bind-mount).
- `/etc/krb5.conf` is the one Samba generates under the private dir.
- `--use-rfc2307` is passed.
- The DNS backend is `SAMBA_INTERNAL`, consistent for later DNS module tests.
- The idmap range and tmpfs/native-ACL points from Container Runtime apply.

### Consequences

- Molecule `prepare.yml` provisions the DC, then seeds the objects that
  `converge.yml` will modify / disable / delete / purge (so those transitions
  are real changes once and no-ops on the idempotence run).
- `converge.yml` exercises all four modules against the local DC and must be
  idempotent.
- The idempotence step (a second converge run yielding `changed: false`) is the
  check that the unit mocks cannot make; `verify.yml` then asserts the resulting
  state through the `*_info` modules.

---

## Connection Model

Every module connects to the DC with explicit caller credentials
(`server`/`username`/`password`/`realm`) over LDAP using SASL/GSSAPI with signing
and sealing on port 389; the GSSAPI layer encrypts the traffic, so no LDAPS or
StartTLS is involved. Kerberos is required (`MUST_USE_KERBEROS`, so the bind
fails rather than downgrading to NTLM), sealing is forced
(`client ldap sasl wrapping = seal`, so it fails rather than downgrading to an
unencrypted bind), and the ticket obtained from username/password is held in an
in-memory credential cache (`MEMORY:`) that never touches disk and dies with the
process. Zone create/delete additionally use the `dnsserver` RPC, authenticated
and sealed with the same credentials. The earlier credential-free local paths
(`system_session` against `sam.ldb`, and machine-account RPC) are abandoned: the
deliberate trade-off is that every call now needs reachable LDAP and valid
credentials, in exchange for the DC authorizing each operation against the
authenticated principal (least privilege and an audit trail) instead of an
implicit local-root bypass.

---

### Atomicity of multi-step writes (decided 2026-09-12)

Over `ldap://` there are no transactions: ldb's LDAP backend (`ldb_ildap`)
implements `transaction_start/commit/cancel` as no-ops and AD offers no LDAP
transactions, so the `transaction_*` calls that a local `sam.ldb` would honour
give nothing here.

Decision: a create is made all-or-nothing by **compensation**. The add itself
carries as much as samba's `newuser`/`newgroup` take (revised 2026-09-12): the
container (`path`, relative to the domain DN), the names, mail, description
and the POSIX attributes, so the common create is a single operation with no
rename or modify after it. In the logic layer, once that add of this run
succeeded, every remaining step (an explicit display name, the enabled state,
membership, and the move a domain-root path needs because the relative form
cannot express it) is guarded; if one fails, the object this run created is
deleted again and the module fails with the cause and the note that the
partial object was removed. Only an object that did not exist at the start of
the run is ever removed (a concurrent create is reported, not undone). Changes
to an existing object stay separate LDAP operations: a failure leaves the
earlier steps applied, and the next run reconciles the rest (idempotency).
`samba_ou` creates with a single add and needs no compensation. As with
`samba-tool user create`, `newuser` derives `displayName` from the names when
no explicit display name is given; the logic mirrors that derivation so the
diff and check mode predict it.

Verified live on all four distributions: samba's `newuser` adds the account
first and sets the password second, but wraps that second step in its own
`_CleanUpOnError` context, which deletes the account again when the password
is rejected - samba compensates for the very same reason (no transactions over
LDAP). So a password the domain policy rejects (LDAP 19/53,
`check_password_restrictions`) leaves no account and the module reports the
cause cleanly instead of a traceback. The module's own compensation covers its
steps after the add and any leftover a samba release without that cleanup
would leave.

---

## samba_provision (setup module)

### Context

A new module, `samba_provision`, performs the first-time provisioning of a Samba
AD DC. This is fundamentally different from the object modules (`samba_user`,
`samba_group`, `samba_ou`, `samba_dns_*`): it creates the domain itself, before
any DC exists to connect to. Per the decision policy in CLAUDE.md, the
`samba.provision` bindings API was verified (against samba 4.23.8) and this
decision proposed to the maintainer before any module code is written.

### Decision

`samba_provision` is a *setup* module, not an object module, and deliberately
departs from several collection conventions:

- **No connection doc_fragment, not in the `jomrr.samba.all` action group.**
  There is no DC to connect to during provisioning, so the GSSAPI `ldap://`
  connection layer (`server`/`bind_username`/`bind_password`/`realm`) does not
  apply. The module acts on the local machine that is becoming the DC.
- **Local-only, mandatory.** Unlike the object modules (fully remote-capable
  over `ldap://`), `samba_provision` must run on the future DC itself
  (`hosts: <dc>` / `delegate_to`). It calls `samba.provision.provision()`
  locally and opens the local `sam.ldb` directly.
- **`state` present only.** No `absent`; destroying a domain is intentionally
  not offered. Only provisioning; joining an existing domain is a future
  separate module, not this one.
- **Binary, non-incremental idempotency.** Idempotency is "is a DC already
  provisioned here, yes/no", not the read-diff-write of the object modules. An
  already-provisioned domain is never re-provisioned and never reconciled
  against the module's parameters: `present` means only "ensure a DC exists
  here", not "ensure a DC with exactly these parameters". A parameter mismatch
  against an existing domain is neither an error nor a change.
- **`samba.provision` bindings, lazy-imported.** Consistent with the Samba
  Backend decision (native bindings, not a `samba-tool` subprocess).
  `samba.provision` (and `samba.auth`, `samba.param`, `samba.functional_level`,
  `samba.dsdb`) are absent in the sanity container, so every import is lazy
  (`find_spec` / `import_module` inside a function), the same mandatory pattern
  as `samba_conn`.

### Verified API (samba 4.23.8)

- `provision(logger, session_info, ...)`: `logger` and `session_info` are the
  only positional requireds (48 parameters total); everything else is keyword
  with sane defaults. `samba-tool domain provision` itself calls this with
  `logger=get_logger(...)`, `session_info=samba.auth.system_session()` and
  `lp=sambaopts.get_loadparm()`.
- Module option -> `provision()` parameter mapping:
  - `realm` -> `realm`; `domain` (NetBIOS) -> `domain`; `hostname` ->
    `hostname`.
  - `dns_backend` -> `dns_backend`, one of `SAMBA_INTERNAL` / `BIND9_DLZ` /
    `BIND9_FLATFILE` / `NONE`.
  - server role -> `serverrole="dc"` (samba canonicalizes via
    `sanitize_server_role` to `"active directory domain controller"`).
  - function level -> `dom_for_fun_level`, mapped from a friendly string via
    `samba.functional_level.string_to_level`; valid keys are `2000`, `2003`,
    `2008`, `2008_R2`, `2012`, `2012_R2`, `2016`; samba's own default when
    unset is `DS_DOMAIN_FUNCTION_2008_R2`.
  - admin password -> `adminpass` (secret -> `no_log`); samba enforces password
    quality, so a weak password fails provisioning with a clear error.
  - `use_rfc2307` -> `use_rfc2307` (bool).
- Not exposed (internal/dangerous; left at samba defaults): the `*dn` overrides
  (`rootdn`/`domaindn`/`schemadn`/...), the secret/guid internals
  (`krbtgtpass`/`machinepass`/`*guid`), `targetdir`/`smbconf` paths,
  `backend_store`, `base_schema`, `adprep_level`, `next_rid`, etc.
- Return: a `ProvisionResult` with `server_role`, `paths`, `domaindn`,
  `domainsid`, `names` (`hostname`/`domain`/`dnsdomain`), and `samdb`/`lp`. The
  module returns the non-secret subset (e.g. `domaindn`, `domainsid`,
  `dnsdomain`, server role); `adminpass`/`adminpass_generated` are never
  returned.
- Idempotency open: the local `sam.ldb` path is `lp.private_path("sam.ldb")`
  (`/var/lib/samba/private/sam.ldb` by default, smb.conf-respecting, not
  hardcoded). "Provisioned" = the file exists AND opens as
  `SamDB(url=<path>, session_info=system_session(), lp=lp)` and answers a query;
  file absent = not provisioned; file present but unopenable = a clear
  `fail_json` ("present but broken"), never a silent re-provision. This local
  `system_session` open is the one place the collection still uses the
  credential-free local LDB path that the object modules abandoned (see
  Connection Model), justified because provisioning is inherently pre-DC and
  local, with no DC to authenticate against yet.

### Open design points (settled in Phase 2)

- **check_mode**: provisioning cannot be dry-run by samba. `check_mode` reads
  the idempotency state only (provisioned yes/no) and returns `changed`
  accordingly, without provisioning. `supports_check_mode=True` with that
  read-only behaviour.
- **no_log**: `adminpass` is a secret (rule 8) -> `no_log` on the option; never
  in return, diff or error.
- **Non-idempotency boundary**: an existing domain is never re-provisioned or
  diffed; a parameter mismatch is a no-op, not a failure (`present` = "a DC
  exists here").
- **Race/TOCTOU (rule 9)**: the window between the "not provisioned" check and
  `provision()` is negligible; provisioning is a one-time setup step, not a
  concurrent path. `provision()` into a non-empty private dir fails on its own,
  which is surfaced as a clear `fail_json` rather than a traceback.

### Status

Proposed to the maintainer in this phase (verification only). No module code is
written until this decision is accepted; Phase 2 implements on this finding.

---

## Join module family (samba_join_dc / samba_join_member / samba_join_sssd)

### Context

Three setup modules join a host to an existing domain, all run locally on the
joining host like `samba_provision`. The mechanism was verified against samba
4.23.8 / adcli 0.9.2 before any code; this records the decisions.

### The cut: by mechanism, not by purpose

The family is split by **join mechanism and the artifact it writes**, not by the
host's intended purpose:

- `samba_join_dc` - `samba.join.join_DC` bindings, full DC replication.
- `samba_join_member` - `samba.net_s3.join_member` bindings, writes
  `secrets.tdb` (the Samba-native, winbind-backed path).
- `samba_join_sssd` - `adcli join` (CLI), writes a Kerberos **keytab** (the
  SSSD-native path).

**There is no `samba_join_client` and no `backend` switch.** The earlier plan
(a `samba_join_client` with `backend: winbind | sssd`) is replaced by this
honester cut. Rationale: at the *join layer* a winbind "client" enrolment is
**identical** to `samba_join_member` (both are `net_s3.join_member` →
`secrets.tdb`); "client vs. member" is a **role-level** distinction (how the host
is configured and used), not a module-level one. The only real fork is the
artifact: `secrets.tdb` (winbind) vs a keytab (SSSD). So the two artifacts *are*
the two modules (`samba_join_member` and `samba_join_sssd`), and a `backend`
parameter would have been a false abstraction over what are really two different
tools writing two different files.

### Decision

- **Strict module boundary.** Each module performs only the join act plus its
  idempotency detection, and stops there. NOT in the module: smb.conf/sssd.conf
  templating, enabling/starting daemons (winbind/sssd), or wiring the
  nsswitch/PAM/authselect stack. Those are orchestration and belong in the
  (later) role. Rationale (best practice + the Samba Backend decision): the
  module owns only the stateful operation a `command` models badly; templating,
  daemons and the host stack are orchestration the role owns. This boundary is
  also forced by the mechanism: the Samba member join binding needs a configured
  smb.conf (realm, workgroup, `server role = member server`) to already exist, so
  the role configures smb.conf first and the module then performs the join
  against it.
- **Local-only, not in the `jomrr.samba.all` action group, `state` present
  only**, binary idempotency - same shape as `samba_provision`. No `absent`
  (un-joining is not offered in this family).

### Verified mechanism (samba 4.23.8 / adcli 0.9.2) and the bindings-vs-CLI finding

The expectation that the member join is CLI-only is **largely refuted** -
bindings exist for it; only the SSSD/adcli path is genuinely CLI-only:

- **samba_join_dc - bindings.** `samba.join.join_DC(logger, server, creds, lp,
  site, netbios_name, dns_backend, machinepass, ...)` (class `DCJoinContext`,
  `do_join()`/`join_finalise()`). This is the binding behind `samba-tool domain
  join <realm> DC`, analogous to `provision()`. Consistent with the Samba
  Backend decision; lazy-imported.
  - **Verified mechanism quirk (`netbios_name` is effectively required).**
    Although `netbios_name` looks optional in the signature, `DCJoinContext`
    runs its entire SPN/DN setup only inside `if netbios_name:`; passing `None`
    or an empty value leaves `ctx.SPNs` unset, so `do_join()` later crashes with
    `'DCJoinContext' object has no attribute 'SPNs'`. `samba-tool` always derives
    one. Consequence: the module derives the NetBIOS name from loadparm/the
    hostname (`lp.get("netbios name")`, the same default `samba-tool` uses) when
    the caller omits it, and never passes `None` to `join_DC()`. Surfaced only by
    the live multi-host Molecule join; mocked units, which stub `join_DC`, could
    not see it.
  - **Verified mechanism quirk (DNS-RPC signed, decided 2026-11-26).**
    `DCJoinContext.join_add_dns_records()` registers the new DC on the existing
    one with `dnsserver.dnsserver("ncacn_ip_tcp:<server>[sign]", ...)`, the only
    signed DCE/RPC connection of a DC join (DRSUAPI and replication are sealed;
    the signed LSA connections run only for a subdomain join). Verified in samba
    4.24.7 and at tag `samba-4.25.1`. Integrity-only DCE/RPC hangs once Kerberos
    negotiates an RFC 8009 (AES-SHA2) subkey, as the crypto policies of Fedora and
    openSUSE do when the Kerberos profile includes `/etc/krb5.conf.d/` (the
    samba_ad_dc role does since its commit 51ba6b7): `gssapi_get_sig_size()`
    (`auth/kerberos/gssapi_helper.c`) sizes a signing-only signature with fixed
    values (37 bytes for DES/RC4, 28 otherwise), which only fits AES-SHA1; for
    sealing the size comes from `gss_wrap_iov_length()`. No smb.conf option
    raises a `[sign]` binding to sealing; the auth level comes from the binding
    string alone. Consequence: for the duration of `join_DC()` the module
    replaces the module-global `dnsserver` name in `samba.join` with a proxy that
    opens the same binding with `[seal]` and delegates everything else to the
    real `samba.dcerpc.dnsserver`, then restores it. This applies the Connection
    Model's sealing stance for DNS-RPC to the join, without a copy of samba's
    join code (subclassing `DCJoinContext` would duplicate
    `join_add_dns_records()`) and without weakening the distribution's Kerberos
    policy. The `join_dc` Molecule joiner includes `/etc/krb5.conf.d/` like the
    role, so a regression shows as a hanging join. The proxy can go once samba
    sizes RFC 8009 signatures correctly or seals the connection itself.
- **samba_join_member (winbind) - bindings.** The standard AD member join is
  `samba.net_s3.Net(creds, s3_lp, server).join_member(dnshostname, createupn,
  createcomputer, osName, osVer, osServicePack, machinepass)` - the source3
  `net ads join` code path, which writes the machine secret to `secrets.tdb`
  (what winbind reads). It is a real binding, not a subprocess. It does require a
  configured smb.conf (the s3 LoadParm is loaded from it), which the role
  provides per the boundary above. Lazy-imported.
  A winbind-backed *client* enrolment uses this very same operation (net_s3
  `join_member` -> `secrets.tdb`), which is exactly why it is **not** a separate
  module: see "the cut" above.
- **samba_join_sssd - CLI only: the documented exception to the bindings rule.** There is no
  Python binding for `adcli` (it is a separate C tool from the realmd project;
  `import adcli` does not exist). `adcli join` is the low-level pure-join
  component: it creates the machine account and writes a Kerberos **keytab**
  (default `/etc/krb5.keytab`, which SSSD reads), WITHOUT touching
  sssd.conf/nsswitch/PAM - exactly the module boundary, unlike `realm join` which
  does the whole stack. Verified flags (adcli 0.9.2): `adcli join --domain=<realm>
  --login-user=<user> --stdin-password` with optional `--domain-controller`
  (DC discovery via DNS SRV otherwise), `--host-fqdn`, `--domain-ou`. This is the
  **one deliberate subprocess/CLI in the collection and a justified exception to
  the bindings-only rule**: no binding exists, and `adcli` is the
  correct boundary-respecting tool. The CLI call is wrapped and made safe (see
  Security), localised to this single module.

### Idempotency discriminators (binary, per module)

- **samba_join_dc:** a local `sam.ldb` exists AND its domain (realm / domain SID)
  matches the join target. No `sam.ldb` -> not joined. A `sam.ldb` whose domain
  differs from the target -> this host is already a DC of a *different* domain ->
  clear error, never re-join. (This dissolves the provision-vs-join ambiguity:
  the module ensures "this host is a DC of the target domain"; an existing
  matching DC is the no-op. **Empirically confirmed** by the live multi-host
  Molecule test: the local DC's domain identity is reliably readable and
  comparable to the target: the replication proof (a `repltest` user seeded on
  the existing DC and found in the joiner's replica) passed on all four joiner
  distros, the second run was an idempotent no-op, and the foreign-domain refusal
  fired live.)
- **samba_join_member:** the local join artifact decides.
  `samba.credentials.Credentials.set_machine_account(lp)` loads the machine
  account from the local secrets store (what `net_s3.join_member` wrote);
  `NT_STATUS_CANT_ACCESS_DOMAIN_INFO` (matched by code) means "not a member",
  any other NTSTATUS is a clear error. No subprocess, no DC contact.
- **samba_join_sssd:** the local join artifact decides. The keytab adcli
  writes (`/etc/krb5.keytab` by default; the `keytab` option names another
  and is passed as `--host-keytab`) holds a machine principal for the realm
  (`host/<fqdn>` or `<NAME>$`); it is read with a small standard-library
  keytab parser (`module_utils/samba_keytab.py`, principal names only). A
  missing keytab means "not joined", an unreadable or malformed one is a clear
  error. No subprocess, no DC contact.
- **Why local, not `testjoin` (revised 2026-09-12):** `net ads testjoin` and
  `adcli testjoin` answer "is the join valid against a DC right now" - they
  need a reachable DC found by DNS-SRV discovery, a working KDC and a sane
  clock. Using that as the idempotency discriminator turned every such failure
  into a *destructive* re-join (new machine password / keytab), and a plain DC
  outage into a misleading "joining failed" plus a false `changed` in check
  mode. A configuration-management module must never derive a destructive
  action from an uncertain observation, so the discriminator is the local
  artifact, exactly like `samba_join_dc` and its local `sam.ldb`. `testjoin`
  remains what it is good at: an external verification in the Molecule verify
  plays. A deliberate re-join is an explicit `force: true` on both modules
  (always a change; requires `bind_password`). The earlier idea of
  "`secrets.tdb` presence as the weaker fallback" was the right instinct in the
  wrong role and was never implemented; it is superseded by this decision.

### Computer account location (samba_join_member `computer_ou`, samba_computer)

- **The join only creates (2.2.0).** `computer_ou` is passed to the join as
  `createcomputer`: an account the join creates lands in that OU, which a
  delegation limited to the OU needs. An existing account is not moved.
- **Why the join cannot move (verified live, samba 4.24.6).**
  `libnet_join_precreate_machine_acct` has a move branch for an account that
  already exists, but it is unreachable: `ads_create_machine_acct` finds the
  existing account itself, only resets its password over LDAP and reports
  success. A forced re-join with `createcomputer` left the account in
  `CN=Computers` on all four distros; a join that had to create the account
  (after it was deleted on the DC) put it into the OU.
- **Moving belongs in `samba_computer` (decided 2026-09-25).** A move needs an
  authenticated LDAP connection (`connect_samdb`), and on a member that needs
  DC-side libraries a client install lacks - verified live: without them the
  bind is anonymous on Debian/Ubuntu (no `ildap`, `samba-dsdb-modules`), fails
  on openSUSE (`samba-ldb-ldap`), and `samba.samdb` is missing on Fedora
  (`python3-samba-dc`, `samba-ldb-ldap-modules`). So the move is the job of
  the object module `samba_computer`, which runs against the DC through the
  action group like `samba_user`, where the libraries are present. The members
  stay lean, the join modules stay purely local, and one behaviour covers every
  computer: Windows clients, SSSD hosts (`adcli --domain-ou` is create-only as
  well) and Samba members.
- **samba_computer scope.** Move only: `name` + `path`; the account must exist,
  the module never creates or deletes one. An omitted `path` means the domain's
  default Computers container (the well-known object, so a redirection is
  honoured), like `samba_user` and the Users container. Domain controller
  accounts (DC and RODC) are never matched, so a DC is never moved out of
  `OU=Domain Controllers`. `samba_computer_info` queries the same accounts.

### libnet output on stdout (samba_join_member)

- **Not captured (decided 2026-09-25).** libnet writes errors of the join, such
  as a failed DNS update, straight to C stdout: `d_printf(_("DNS Update for %s
  failed: %s\n"), ...)` in `net_update_dns_internal()` (samba
  `source3/utils/net_ads_join_dns.c`); its caller `net_ads_join_dns_updates()`
  adds a summary on stderr. Ansible filters the non-JSON lines around the
  module result and shows them as a warning ("Module invocation had junk after
  the JSON data: DNS Update for ... failed: ..."). That warning is the intended
  signal, so the module does not capture the output. Ansible drops the stderr of
  a successful module.
- **Verified live (samba 4.24.6).** The forced re-join after the account was
  deleted on the DC (join_member verify) was recorded on the member stream by
  stream: the DNS line is in the module process's stdout, after the JSON,
  because it waits in the C stdio buffer until the process exits; stderr holds
  `DNS update failed: NT_STATUS_UNSUCCESSFUL`. The podman connection keeps both
  streams apart. `Transcript` in `samba_local` swaps only Python's
  `sys.stdout`, so it would not catch this output either.

### Open design points

- **check_mode:** joining cannot be dry-run; check_mode reads the join state
  only (the discriminators above) and reports `changed` without joining.
  `supports_check_mode=True` for all three.
- **Security (rule 8):** the domain-admin join password is `no_log` and never
  appears in return, diff, error or log. Credential passing, verified:
  - bindings (join_DC, net_s3 join_member): via `samba.credentials.Credentials`
    (`set_password`), never on a command line. Kerberos is required by default
    (`use_kerberos: required`, the same stance as the object modules; decided
    2026-09-12): `guess()` alone would leave smb.conf's `client use kerberos`
    (usually "desired", samba-tool's try-Kerberos-then-NTLM), so the module
    pins the policy explicitly. `use_kerberos: desired` restores the fallback
    for hosts whose Kerberos client setup is incomplete at join time - a join
    is bootstrapping, which is why this is configurable here and not for the
    object modules. adcli always uses Kerberos.
  - `adcli join`: `--login-user=Administrator --stdin-password`, the password fed
    on **stdin**, never as an argv (which would show in `ps`).
  - The modules run no `net` subprocess any more (the membership decision is
    local, see above). Where the Molecule verify plays still call `net` or
    `samba-tool` for external verification, credentials go via the `PASSWD`
    environment variable, never `-U user%password` on the command line.
- **Race/TOCTOU (rule 9):** the window between the state check and the join is
  negligible (one-time setup, not a concurrent path); a join failure is turned
  into a clear `fail_json`, not a raw traceback.
- **Imports/subprocess:** the binding paths are lazy-imported (`samba.join`,
  `samba.net_s3`, `samba.credentials`, `samba.param`) like `samba_conn`; the
  adcli/net paths are subprocesses whose only safety concern is credential
  handling (above), not the sanity-container import constraint.
- **Lesson for the binding-based join modules (optional-vs-required parameters).**
  The `netbios_name` finding above generalises: a Samba join binding can declare
  a parameter optional in its signature yet trip over `None` internally (here the
  whole SPN/DN setup is gated on it). For `net_s3.join_member` and the adcli path,
  verify per-parameter whether "optional" really means optional or whether the
  binding expects the value `samba-tool` always supplies (e.g. `dnshostname`,
  `machinepass`), and derive a sane default in the module rather than forward
  `None`. This class of bug is caught only by a live join, not by mocked units
  that stub the binding, so each join module needs its own live Molecule pass.

### Status

Implemented. All three modules (`samba_join_dc`, `samba_join_member`,
`samba_join_sssd`) exist with unit tests; `samba_join_dc` and
`samba_join_member` additionally have live multi-host Molecule scenarios green on
four distros, and `samba_join_sssd`'s scenario is the next phase. The notable
revisions to the initial expectation are settled: member/winbind join has a
binding (net_s3), the CLI exception is limited to the SSSD/adcli path, and -
correcting the earlier "`backend` matters at the module level" finding - the
family is cut by mechanism into `samba_join_member` (net_s3 → secrets.tdb) and
`samba_join_sssd` (adcli → keytab) with **no** `samba_join_client`/`backend`
switch (see "the cut" above).

**Deprecated (2026-10-05):** `samba_join_sssd` is deprecated and will be removed
in 3.0.0. The SSSD join moves into a planned SSSD client role that also sets up
sssd.conf, nsswitch/PAM and the SSSD daemon, which this module deliberately
leaves to the caller; the `join_sssd` scenario's client fixture is that role's
prototype. Until the removal the module ships and is tested unchanged. With the
removal, the adcli exception to the bindings rule leaves the modules.

---

## NT ACLs (samba_ntacl)

### Context

A file server share needs an authoritative NT ACL and owner on its root and on
managed folders, missing folders created, and inheritance (and optionally
ownership) passed on to everything else, including files copied onto the share
over SSH, which have no NT ACL.

### Decisions (2026-09-25)

- **Local module, VFS path.** `samba_ntacl` runs on the file server as root,
  not in the action group. It reads and writes with `samba.ntacls`
  (`getntacl`/`setntacl`, `use_ntvfs=False`, `service=<share>`), so the ACL
  goes through the share's VFS stack exactly as smbd stores it; owner and
  group set this way also set uid/gid, and smbd derives the rwx bits from the
  DACL. The share's `vfs objects` must include `acl_xattr`: only then is "no
  NT ACL" detectable (`getntacl(direct_db_access=True)` fails with ENODATA)
  instead of a DACL synthesized from the POSIX mode. `setntacl` always writes
  OWNER|GROUP|DACL|SACL, so the current SACL is written back unchanged (the
  SACL is not managed).
- **Inheritance like smbd.** The inherited ACEs are a port of samba's
  `se_create_child_secdesc` (libcli/security/secdesc.c), the function smbd
  uses for objects created over SMB. It marks ACEs INHERITED only when the
  parent carries `SEC_DESC_DACL_AUTO_INHERITED`, so every ACL is written with
  that flag; otherwise objects created over SMB would look different on every
  run. Explicit ACEs are written in canonical order (deny before allow), the
  inherited ones follow in the order of the port.
- **Names over LSA.** Trustee, owner and group names (well-known principals
  included) are resolved with `LookupNames3` on a DC found by `finddc`, with
  the file server's machine account - bindings only.
- **No idmap pre-check.** Whether owner, group and domain trustees map to a
  uid/gid is left to smbd, which refuses the write; the module reports path
  and NTSTATUS. Verified in the source: `passdb.PDB.sid_to_id` maps only the
  local SAM, Unix and BUILTIN SIDs, never AD SIDs on a member, and there is no
  Python binding for winbind's idmap. Check mode does not see this case; with
  `idmap_ad` every domain trustee needs a uidNumber/gidNumber.
- **Propagation.** `propagate`: none leaves the other objects alone; inherit
  keeps their own ACEs (only a stored NT ACL has any) and recomputes the
  inherited part, a protected object keeps its ACL; replace leaves only the
  inherited ACEs and removes the protection (Windows' "replace all child
  permission entries"). `propagate_owner=parent` gives them the owner and
  group of the nearest managed folder. Symlinks are not followed and other
  file systems are not entered.
- **SELinux.** Created folders get the default context of their path through
  `AnsibleModule.set_default_selinux_context` (matchpathcon, what `restorecon`
  applies), a no-op without SELinux.

---

## Password policy modules (samba_password_policy / samba_password_settings)

### Context

The domain password policy is a set of attributes on the domain object
(`minPwdLength`, `pwdHistoryLength`, the ages and lockout timers as negative
100-nanosecond ticks, the two booleans as bits of `pwdProperties`); a
fine-grained policy is a `msDS-PasswordSettings` object (PSO) below
`CN=Password Settings Container,CN=System` with its own `msDS-*` attributes, a
precedence and the subjects it applies to. `samba-tool domain passwordsettings`
manages both. Requested by the maintainer (2026-09-12) from an example
implementation; the decisions below are that example's, adapted to this
collection's layering.

### Decision

- **Two object modules**, `samba_password_policy` (the domain's policy, a
  singleton) and `samba_password_settings` (one PSO, `state` present/absent),
  sharing the `settings` option through the `jomrr.samba.password_settings`
  doc fragment, the connection layer, and one logic and one I/O module
  (`samba_password_policy_logic`, `samba_password_policy_io`, the latter a
  `SambaObjectIO`). Both are in the `jomrr.samba.all` action group.
- **Only what is given is managed.** The domain policy changes the settings
  given and preserves every other bit of `pwdProperties`. A new PSO copies
  the settings not given from the domain policy (what `samba-tool ... pso
  create` does; the attributes are mandatory), an existing PSO keeps its own.
  `applies_to` is the exact set of subjects (users and global security
  groups, by `sAMAccountName` or DN); an empty list removes every assignment.
- **Encoding mirrors samba-tool, verified against samba 4.24.6** (`netcmd/pso.py`,
  `netcmd/domain/passwordsettings.py`): ticks are `-(value * unit)`;
  `maximum_age_days` 0 is NEVER (-2^63) for the domain and for PSOs; the
  domain's lockout duration and window at 0 are NEVER too ("until an
  administrator unlocks"), a PSO stores 0 for them, and a PSO inheriting a
  NEVER lockout timer from the domain gets 0. Reading maps NEVER to 0 and a
  whole number of units to an `int`.
- **One write per object**: the changed attributes go in a single modify (or
  the add); check mode computes the same diff without writing. Validation
  stays with what the example had (no negative values, minimum age below
  maximum age unless the maximum is 0); everything else the DC refuses is
  reported through the shared error mapping.
- No `_info` modules for now: the modules' own return values (`settings`,
  `applies_to`, `precedence`) are the read path, and `samba-tool` remains the
  independent cross-check in the integration test.

### Status

Implemented with unit tests (logic and I/O) and covered in the default
Molecule scenario: the domain policy is tightened, a PSO with two subjects and
one inheriting every setting are created, a seeded PSO is removed, and
`samba-tool domain passwordsettings show` / `pso show` confirm what the modules
wrote.

---

## Schema extensions (samba_schema_extension)

### Context

Sites extend the AD schema for Windows LAPS, OpenSSH public keys (the
openssh-lpk `sshPublicKey`/`ldapPublicKey` pair) and LDAP compatibility
(`entryUUID`/`nsUniqueId`). Schema changes are one way (the Samba wiki: "You
may only add schema, but you can never remove it"), replicate forest-wide and
must be made on the schema master; Samba refuses schema writes unless the
writing process sets `dsdb:schema update allowed`. The maintainer had a static
LAPS module and asked (2026-09-12) whether one generic module or specialised
ones are more efficient and safer.

### Decision

- **One module, `samba_schema_extension`, with a catalog.** The mechanics are
  the same for every extension (attributes, then classes, then links into
  existing classes, plus extended rights), so the engine exists once; the
  definitions live in `module_utils/samba_schema_catalog.py` as reviewed data
  with their sources. Playbooks choose an extension by name; free-form schema
  definitions from playbooks are deliberately not offered - a typo in an OID
  or a syntax is permanent and forest-wide.
- **Local on the schema master**, like the setup modules: `sam.ldb` by path,
  system session, `dsdb:schema update allowed` on the module's own LoadParm
  (what `ldbmodify --option=...` does), the default smb.conf. A DC that does
  not hold the schema FSMO role is refused. Over LDAP the DC's own smb.conf
  would have to allow schema updates and there would be no transactions.
- **Phases with a reload between them**, each a local ldb transaction:
  attributes and rights, then classes (which may contain the new attributes),
  then links (which may name the new classes); `schemaUpdateNow` after each
  applied phase, as the existing LAPS module did.
- **Only ever extend.** Missing entries are added, `mayContain` and
  `auxiliaryClass` only gain values, a differing property is set and one the
  directory considers immutable (OID, syntax, schemaIDGUID) is left to the
  directory to refuse, reported as is. No `state: absent`.
- **Catalog:** `laps` from Microsoft's LAPS technical reference and [MS-ADA2]
  (OIDs, syntaxes, searchFlags 904, the `f3531ec6-...` property set, the
  computer class link); `sshpublickey` and `ldapcompat` from the Samba wiki's
  LDIFs including their fixed schemaIDGUIDs. The wiki links `ldapPublicKey` to
  nothing; the catalog links it to `user` as an auxiliary class, otherwise no
  account could carry a key. Microsoft publishes no fixed schemaIDGUIDs for
  the LAPS attributes (checked: technical reference, [MS-ADA2], the Samba
  community LDIF), so the directory assigns them; the property set GUID, which
  LAPS delegation uses, is the published one. Should a source for the
  Windows-assigned GUIDs turn up, they are a catalog change.

### Status

Implemented with unit tests (planner, catalog consistency, I/O) and covered in
the default Molecule scenario: all three extensions applied on the single DC,
idempotent on the re-run, `ldbsearch` confirms the entries and a user takes an
`sshPublicKey` through the extended `user` class.

---

## Batch modules (samba_ous / samba_users / samba_groups / samba_dns_zones / samba_dns_records)

### Context

The object modules manage one object per call. In a loop every element costs a
task round trip, an LDAP connection and a Kerberos login; a run that changes
nothing over a few dozen objects takes minutes. Requested by the maintainer:
per object kind one module that manages a whole list over one
connection, with the single modules and their behaviour unchanged.

### Decision

- **Five modules, named in the plural**, each with the connection options once
  and one list option (`ous`, `users`, `groups`, `zones`, `records`). All are in
  the `jomrr.samba.all` action group.
- **One source per object kind.** The per-object options are `argument_spec()`
  in the logic module (plus `REQUIRED_IF` for records), used by the single
  module as its spec and by the batch module as the sub-spec of its list, so
  defaults, aliases, choices, `no_log` and `required_if` cannot drift. The I/O
  classes moved from the module files into `module_utils` (Ansible ships a
  module only its `module_utils`), unchanged; the single modules import them.
- **One element is one `logic.run()`.** The batch module connects once, builds
  one I/O instance and calls the single module's `run` per element in list
  order (`samba_batch.Batch`). An element therefore ends in the same state and
  reports the same change as the single module would. `samba_dns_zones` keeps
  the lazy DNS-RPC connection of the shared I/O instance: at most one, none if
  no zone changes.
- **Result.** `<list>` holds, per element, its identifier, `changed` and what
  the single module returns; `changed_<list>` holds the identifiers of the
  changed elements; `diff` is the list of the single modules' diffs, each
  headed by its identifier. Not `results`: Ansible reserves that name for
  loops. A record is identified by zone, name, type and value, an OU by name
  and path, the others by their name.
- **Failure.** The first failing element ends the call with `fail_json`. Nothing
  is taken back; the message names the element (position and identifier) and
  the identifiers already changed, and the result carries `<list>` and
  `changed_<list>` of the elements handled so far.
- **Groups in two passes** (`samba_group_logic.run_list`): first every element
  without its `members` (create, modify, remove), then the memberships of the
  elements that give `members`. A group can so name a group that stands later
  in the list. The two results of an element are merged into what the single
  module reports. An element without `members` leaves the memberships alone.
- **Check mode sees the list.** Only in check mode the I/O is a subclass
  (`PlannedOuIO`, `PlannedGroupIO`) that remembers what earlier elements would
  create and answers `parent_exists` and `resolve_members` with it (DN
  equality through `ldb.Dn`). A real run uses the plain I/O class.
- **Passwords.** `password` is `no_log` as a sub-option; the logic never puts a
  password into a result, diff or error, so `changed_users` can be shown.

### Limits (documented in the modules)

- Check mode knows dependencies within one call only: a user in an OU that a
  `samba_ous` task would create fails in check mode, as `samba_user` does.
- An object listed twice is predicted against the unchanged directory the
  second time in check mode.
- A group created in the first pass stays if its membership fails in the
  second (nothing is taken back); `samba_group` on its own undoes its create.
- `samba_dns_records` raises the zone serial per changed record, as
  `samba_dns_record` does.

### Status

Implemented with unit tests (the frame, and per module `main()` end to end
against a faked directory: mixed lists, check mode, equality with the single
module in both directions, failure at the third of five, one connection for 50
elements) and covered in the default Molecule scenario: each batch module finds
the single module's objects unchanged and the reverse, and mixed lists run in
check mode (nothing written), for real, and again without a change.
