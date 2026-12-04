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

Queries can fool tools, but they carry no real permission.

Because no rules are injected into the Magisk domain anymore, apd cannot switch to a privileged domain either.

So when Magisk is queried, we return the sid of the legitimately existing su domain, letting apd believe the switch succeeded.

su already exists in the stock policy, so the su domain stands in for every privileged domain.

### 3. MAC layer takeover

The su domain itself still has too little permission, and the kernel denies as usual.

So we take over the kernel's denial entry: when the kernel is about to deny, the request passes through the module first, and if the source matches the su-domain rules it is flipped to allow.

Only then does the identity handed out by the query layer actually carry permission.

Inbound requests to components are allowed along the classes those components commonly use: binder, fd, fifo, socket, memfd, process, dir, file.

Requests that miss only lose the audit log; the denial itself is unchanged.

## Interface split

| Interface | Privileged | Unprivileged |
| --- | --- | --- |
| `/access` | Compute permissions on the copy, answer in the kernel's original six-field format | Hand over to the kernel as is |
| `/context` | Restore the context to its canonical form using the copy | Hand over to the kernel as is |
| `/load` | Accept the policy, merge it into the copy in the background, return success | Hand over to the kernel as is |
| `/policy` | Return the clean mirror from before rules were added | Hand over to the kernel as is |
| `/status` | Return the real state | Return the status snapshot taken at install time |

## Diagram

![SELinux_hide_Ind diagram](docs/SELinux_hide_EN.svg)

*Simplified diagram: query isolation, domain-switch deception and MAC layer takeover*

## License

AGPL-3.0
