# Security policy

This repository is part of Hushgard's open cryptography (`hushgard_crypto` and `hushgard_mls`).
It is published so that anyone can check how Hushgard protects conversations. I read every report
about it.

## What the application must check

The engine authenticates messages with MLS. It doesn't know who your users are, so an
application that uses it makes these checks on `sender` of what `process` returns:

- **The author of a message.** A delivery service can label a ciphertext with any author. Drop the
    message unless all of this holds: `credential_type` is `x509` (in a group backed by a CA, refuse
    `basic`), the chain in `cert` verifies to the intermediate you pinned for the organization and to
    your root, the certificate's public key equals `sig_pub` (MLS carries the chain as opaque bytes,
    so without this a member could present someone else's certificate), and its `CN` is the author
    the service claims. `verifyMlsSender` in
    [hushgard_crypto](https://github.com/Nickbur/hushgard_crypto) does this.
- **Expiry.** Don't hold the certificate's expiry against today: a late message carries the
    certificate of its own epoch, which may have run out since. Judge expiry at the time that epoch
    was live.
- **Removed members.** Membership in the epoch of the message, which MLS enforces, is the
    revocation boundary, not your device registry of today. Messages of the last three epochs still
    open, so one can arrive from someone who has since left, and `sender` names them as they were
    when they sent it.
- **Commits.** A Commit is already merged when `process` returns, so it can't be dropped. A
    committer who fails the checks can only be reacted to: warn the user and remove the leaf.
- **Basic credentials.** The name in `identity` is whatever the device chose. It proves nothing
    about the person behind it.

## Reporting a vulnerability

Report vulnerabilities **privately**, never in a public issue or pull request:

- preferred: GitHub's private vulnerability reporting, the **Report a vulnerability** button on
    this repository's **Security** tab;
- or email **support@burakov.net** with the subject "Hushgard security".

Include what you found, how to reproduce it and the version or commit you tested. A suggested fix
in the report helps; I write the fix myself.

Reports about the rest of Hushgard (apps, server software, services) go through the same channels.

## What happens next

- I acknowledge your report within 7 days.
- I confirm the issue, fix it and release the fix, and keep you informed along the way.
- Disclosure is coordinated: publish your findings only after the fix is released, or 90 days
    after your report, whichever comes first. If a fix needs longer, I'll ask you before that date
    and explain why.
- Testing and analysing this code for security research, including paid audits, is allowed by
    its license (GNU AGPL-3.0).

## Supported versions

Security fixes go into the latest released version. Hushgard always ships with the latest
version of its cryptographic libraries.

## Acknowledgements

Researchers who report a valid vulnerability are thanked here, with their consent and under the
name they choose.

_No reports yet._
