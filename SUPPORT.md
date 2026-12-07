# Support

OpenAgenticFramework is open source under Apache-2.0. This page says where to ask, what is supported,
and what this software deliberately does not do.

## Where to ask

| You want to | Go to |
|---|---|
| Report a bug | An issue on the repository the bug is in |
| Ask how something works | A discussion, or an issue labelled `question` |
| Report a security problem | **Do not open an issue.** See [`SECURITY.md`](SECURITY.md) |
| Propose a change | An issue first, then a pull request. See [`CONTRIBUTING.md`](CONTRIBUTING.md) |

## What is supported

Community support, on a best-effort basis, through the issue tracker. There is no service-level
agreement and no response-time commitment. Nobody is on call.

Supported configuration: the versions pinned in `release.yaml`, installed as documented, on a host
that meets the documented requirements. A deployment that substitutes a pinned component is still
welcome to file an issue, and please say what you substituted.

## What this does not do yet

Stated plainly, because finding out later is worse.

- **Remote runners do not exist.** The protocol and packaging are designed and no code is written.
- **Model traffic is not guaranteed to stay on your network.** Provider addresses are checked
  centrally, and a private address needs the installation operator to allow it.
- **Air-gapped operation is not supported** and has not been tested.
- **The SDKs are not built.** The Python and TypeScript repositories hold specifications only.
- **There is no platform signing root yet**, so signed built-in packages fail verification.
- **The connector catalogue is small** compared with established automation platforms, and is not
  going to match them on count.

This list is maintained deliberately. If something here is out of date, that is a bug worth filing.

## Commercial support

None is offered today. If that changes it will be announced in the repository, and it will never
move a feature out of this one.
