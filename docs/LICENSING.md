# Licensing and the pledge

Batonly is published by Rehatch Inc ("we"). This page says which licence covers which part, what we promise about them, and why we ask contributors to sign an agreement.

## Licences

| Part | Licence |
| --- | --- |
| The desktop app, the `batonly` command-line tool, the connector (the background service on the sharer's computer), the shared libraries (`crates/` except the relay), the friend's web page, the protocol specification and the docs | [Apache-2.0](../LICENSE). This is an open-source licence. |
| The relay server (`crates/batonly-relay`, the `batonly-relay` binary) | [Business Source License 1.1](../crates/batonly-relay/LICENSE), with our permission written into it, and AGPL-3.0-only four years after each version is published. This is a source-available licence, not an open-source one. |

## What you may do with the relay without asking

You may read it, change it, and run a relay:

- for your own devices;
- for people you know personally, as long as you do not charge them;
- if you are an organisation, for your own employees and contractors.

## What needs our permission

Running a relay that other people can use: the public, your customers, or the members of a community. This applies whether you charge for it or not. To ask, write to hello@batonly.ai. There is no standard form for the answer yet.

## When a version opens up

Four years after we first publish a version of the relay, that version becomes AGPL-3.0-only. From then on anyone may host it, as long as they publish their changes under that licence. Each version has its own date. [docs/self-hosting.md](self-hosting.md) shows how to run a relay yourself.

## How the two licences meet

The apps do not contain the relay server's code. They talk to a relay through `batonly-relay-client`, which is Apache-2.0. A check in our build (`scripts/ci/check-relay-deps.sh`) fails if any app depends on the relay server.

## The pledge

1. The apps, the command-line tool, the connector, the shared libraries, the friend's web page and the protocol specification are open source under Apache-2.0, and stay so.
2. The relay server is published under the Business Source License 1.1. You may read it, change it, and run it for yourself and for people you know. Running it as a service for anyone else, paid or free, needs our permission. Each version becomes AGPL-3.0-only four years after we publish it.
3. We will not make the terms stricter for code we have already published. A published version keeps the licence it was published under.
4. Sharing with people you know stays free of charge. Everything you need to share with people you know is in the open-source apps. Paid features belong to the hosted service.

The pledge covers the code in this repository, including your contributions to it. It does not cover the hosted service's own code, which is private.

## Why we have a contributor agreement

We ask contributors to sign a Contributor License Agreement (CLA) once, on their first pull request. It is a licence, not a transfer of copyright: you keep the copyright in your work.

It gives us, and everyone who receives Batonly from us, a broad licence to your contribution, with a patent licence, like the Apache Software Foundation's agreement. We need it for these reasons:

- so we can publish your relay code under the Business Source License, and under AGPL-3.0 when each version opens up;
- so we can give permission to others to run the relay as a service, including code that outsiders contributed;
- so code can move between the relay and the Apache-2.0 parts when we reorganise it.

A broad licence could, on paper, allow more than that. The pledge above is how we limit what we do with it: we will not use the agreement to take contributed code away from the licences listed here.

## What the agreement does

- You keep the copyright in your contribution.
- You give us, and everyone who receives Batonly from us, a perpetual, worldwide, non-exclusive, no-charge, royalty-free and irrevocable licence to copy, change, show, distribute and sublicense your contribution. "Non-exclusive" means you can still licence it to anyone else.
- You give a patent licence for any of your patents that your contribution needs. If anyone sues claiming that your contribution or Batonly infringes a patent, the patent licence ends for them.
- You confirm that you have the right to submit the contribution (for example, that your employer allows it), that it is your own work, that you have named any third-party licence or restriction you know of, and, if AI tools helped write it, which ones.
- You agree to tell us if any of that stops being true.
- In return, we agree not to use your contribution in a way that breaks the pledge above.

What it does not do:

- It does not transfer your copyright.
- It does not stop you from using your own contribution anywhere else, under any terms you like.
- It does not oblige us to accept or use your contribution.
- It does not oblige you to support your contribution. You give it "as is", without warranties.

There are two versions, both adapted from the Apache Software Foundation's agreements:

- The [individual agreement](../.github/CLA.md), for contributions you make yourself.
- The [corporate agreement](../.github/CCLA.md), for an organisation whose employees contribute on its behalf.

You sign through Batonly's contributor-agreement bot, which asks once on your first pull request and remembers you after that. We do not use the Developer Certificate of Origin (DCO), so commits do not need a `Signed-off-by` line.

## The name and logo

The code licences do not grant any right to the Batonly name or logo. How you may use them is in [TRADEMARKS.md](../TRADEMARKS.md).
