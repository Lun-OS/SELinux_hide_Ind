# SELinux_hide_Ind

English | [简体中文](README_ZH.md)

A SELinux hiding module for the APatch ecosystem~

> Experimental project, unstable — some devices may deadlock, crash or fail to boot. Tinkering only, and keep a way to unbrick your device ready
> My C is weak, most of the code is vibe-coded and the quality is average. Fragile hearts, no flames please — issues and PRs are welcome

## Direction

Don't touch SELinux policy rules, and don't let other modules touch them either — keep everything stock.

But once the rules are locked down, Magisk modules and apd stop working.

Most of this module exists to patch up that side effect.

## How it works

### 1. Query isolation

The policy query layer splits privileged (uid<10000) from unprivileged (uid≥10000) processes:

- Unprivileged queries pass straight through and get the kernel's real answer
- Privileged queries and policy writes go into a copy; answers come from the copy and the original never sees them

Normal apps see stock SELinux, while root tools see the illusion of "rules I modified myself".

### 2. Domain-switch deception

The magisk domain does not exist in live policy, so ecosystem components cannot switch to it.

So we rewrite the component's domain at exec time: when uid is 0 and the binary lives under `/data/adb/`, `set_security_override` replaces the cred's SID with a component domain that legitimately exists in the stock policy (default su) after the native transition, letting the ecosystem believe the switch succeeded.

The component domain already exists in the stock policy, so the su domain stands in for every privileged domain; query its domain and you only ever see stock su. Real permissions come from the copy policy, see the next section.

### 3. MAC layer takeover

The su domain itself still has too little permission, and the kernel denies as usual.

So we no longer wait for the kernel to deny and flip it afterwards; we replace the decision at its source: hook `security_compute_av` so every permission calculation is answered by a private copy of the policy.

The copy stamps full outbound allow for su and the component domain, inbound seed rules, and marks the component domain permissive, so the identity handed out by the query layer actually carries permission.

The copy is authoritative — it can allow and deny; its result goes into the kernel AVC cache as usual, and the module only runs on a cache miss.

Inbound requests to components are allowed along the classes those components commonly use: binder, fd, fifo, socket, memfd, process, dir, file.

Requests touching hidden domains (su, component domain, vtype) have their audit fields cleared, so neither allows nor denials leak; other requests keep stock audit semantics.

When the copy is replaced (new policy absorbed, recalibration), the AVC cache is flushed and refilled; kernels 6.17+ also get the neveraudit semantics mirrored.

### 4. Supporting Magisk modules: new types

When a Magisk module declares new SELinux types, the policy tool usually reads the current policy, merges the `type` declarations and allow rules, and writes the full binary blob to `/sys/fs/selinux/load`. SELinux_hide_Ind never touches live policy; instead the `/policy` mirror chain and the `/load` copy rebuild make the new types take effect in the private copy.

#### Overall flow

```text
┌──────────────────────────────────────────────┐
│ Magisk module sepolicy:                      │
│ declare new type and rules                   │
└──────────────────────┬───────────────────────┘
                       │ 1. privileged tool reads /policy
                       ▼
┌──────────────────────────────────────────────┐
│ /policy read gate                            │
│ returns previous mirror: absorbed ecosystem  │
│ rules and new type                           │
└──────────────────────┬───────────────────────┘
                       │ 2. tool merges rules, builds full blob
                       ▼
┌──────────────────────────────────────────────┐
│ /load write gate                             │
│ intercepts blob, copies to queue,            │
│ returns write length                         │
└──────────────────────┬───────────────────────┘
                       │ 3. worker parses blob
                       ▼
┌──────────────────────────────────────────────┐
│ parsed into a new private copy:              │
│ new type enters symtab; check magic, parse,  │
│ class count, length not shrinking            │
└──────────────────────┬───────────────────────┘
              ┌────────┴─────────┐
              │ pass             │ fail
              ▼                  ▼
┌──────────────────────────┐  ┌──────────────────────┐
│ capture mirror before    │  │ drop blob            │
│ stamping (has new type)  │  │ gate still returns   │
│                          │  │ write length         │
└────────────┬─────────────┘  └──────────────────────┘
             │ 4. stamp component rules and permissive
             ▼
┌──────────────────────────────────────────────┐
│ new copy replaces old, old retires;          │
│ flush AVC cache                              │
└──────────────────────┬───────────────────────┘
       ┌───────────────┴────────────────┐
       ▼                                ▼
┌──────────────────────────────┐  ┌──────────────────────────────┐
│ privileged /access           │  │ next /policy read            │
│ resolves new type via copy   │  │ gets mirror with new type    │
│ symtab                       │  │                              │
└──────────────────────────────┘  └──────────────────────────────┘
```

1. **`/policy` read**: when a privileged process opens `/policy`, the read gate returns the serialized mirror captured before the module's own rules were stamped. It contains the ecosystem rules absorbed so far and the new types, so the policy tool can merge incrementally.
2. **`/load` intercept and parse**: privileged writes are intercepted, copied to a kernel buffer and handed to a worker asynchronously. The worker parses the full blob into a new private copy; new types enter the copy's symtab with it. Validation requires a valid magic, a successful parse, the same class count as the current copy, and a blob not shorter than the current mirror; adding types alone does not change the class count, so it passes.
3. **Failure handling**: blobs failing the magic, parse, class count or length checks are dropped, and the `/load` gate still returns the write length, so the caller sees success; only size 0, oversize, allocation failure or copy failure return a negative error.
4. **Mirror and swap**: after validation, the mirror is captured before stamping, then the new copy is stamped with component rules, inbound seeds and permissive, then it replaces the old copy (the old copy retires and is freed when the module unloads) and the AVC cache is flushed. The next `/policy` read sees the mirror with the new types and ecosystem rules, but not the module's own stamped component rules.
5. **Queries and rule coverage**:
   - Privileged `/access` parses contexts with the copy symtab and computes permissions with the copy policy, so new types can be resolved and computed.
   - Kernel AVC decisions also run on the copy (see "3. MAC layer takeover"), so the new types' access rules really take effect for privileged domains.
   - Component rules are stamped by name and target attributes; a new type that joins an existing attribute is covered by the component domain's full allow for that attribute, while a type outside any attribute is only bound by its own blob rules.
   - Unprivileged queries (`uid >= 10000`) still take the kernel's original path, reading live policy, and never see the new types.

#### Labeling new file types (vtype)

A type that exists only in the copy, not in live, with role `object_r`, is treated as a virtual file type (vtype):

- Labeling: when `selinux_inode_setsecurity` fails with `-EINVAL`, the current process holds `CAP_MAC_ADMIN`, and the context names a vtype, the module creates an uninterpreted SID with `security_context_to_sid_force` and writes sclass, sid and initialized into the inode security blob via BTF offsets.
- ext4/f2fs main path: the kernel's own `selinux_inode_setxattr` `CAP_MAC_ADMIN` force branch handles it, and the subsequent RELABELTO/ASSOCIATE AVC checks are answered by the copy, so nothing else is needed.
- AVC decision: when a file with an uninterpreted SID is accessed, the module resolves the force context string against the copy symtab and computes the decision with the copy rules.
- Unprivileged processes read live and never see these types.

## Interface split

| Interface | Privileged | Unprivileged |
| --- | --- | --- |
| `/access` | Compute permissions on the copy, answer in the kernel's original six-field format | Hand over to the kernel as is |
| `/context` | Restore the context to its canonical form using the copy | Hand over to the kernel as is |
| `/load` | Accept the policy, merge it into the copy in the background, return success | Hand over to the kernel as is |
| `/policy` | Return the policy mirror from before the module stamps its own rules (includes absorbed ecosystem rules and new types) | Hand over to the kernel as is |

## Diagram

![SELinux_hide_Ind diagram](docs/SELinux_hide_EN.svg)

*Simplified diagram: query isolation, domain-switch deception and MAC layer takeover*

## License

GPLv2
