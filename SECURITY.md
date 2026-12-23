# Security

ssrflint reads the source files inside the paths you point it at and prints a
report. It makes no network connections, does not run or fetch any URL it finds,
does not read `.env` files and does not write files other than the output you
redirect.

## Supported versions

Only the latest release of ssrflint receives security fixes. Before 1.0, that is
the newest 0.x release.

## Reporting a vulnerability

Please report vulnerabilities privately:

- GitHub private vulnerability reporting on this repository (Security tab,
  "Report a vulnerability"), or
- email to info@uc.surf

Include the version, the command you ran, and a minimal source file or
directory layout that shows the problem. Do not open a public issue for an
unfixed vulnerability.

We acknowledge reports within 3 business days and aim to share an assessment
within 10 days.

Things that count: reading a file outside the paths you named, following a
symlink out of them, opening a network connection, or unbounded memory or time
on a hostile source file.

Things that do not count: code that passes the checks but is still vulnerable
to SSRF. The checks match patterns in the source text, and the README lists
what they cannot see.
