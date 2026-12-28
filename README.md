# React2Shell Detector

Finds apps exposed to React2Shell (CVE-2025-55182) and exploitation attempts in captured HTTP traffic.

Python 3 only, no extra packages.

## What it finds

- Vulnerable `react-server-dom-*` and Next.js versions in `package-lock.json` and `node_modules`
- Flight references combined with prototype access in POST bodies
- Error digests in the response, which can mean that code ran

## Usage

```bash
python3 react2shell_detector.py http samples/http.jsonl
```

Output with the included sample data:

```
[HIGH] 203.0.113.77 /: Flight reference with prototype access: exploitation attempt
[CRITICAL] 198.51.100.9 /: exploit pattern and an error digest in the response: possible code execution
2 finding(s)
```

Run the tests with `python3 -m unittest`.

## Good to know

- The HTTP check needs request bodies, from a WAF, proxy or packet capture. Normal access logs do not have them.
- To check a project, run `python3 react2shell_detector.py project /path/to/app`.
- yarn and pnpm lock files are not read. Install the packages first, so that `node_modules` can be checked.
- Covers CVE-2025-55182 only, not later React or Next.js vulnerabilities.

MITRE ATT&CK: T1190

## References

- https://www.microsoft.com/en-us/security/blog/2025/12/15/defending-against-the-cve-2025-55182-react2shell-vulnerability-in-react-server-components
- https://www.elastic.co/docs/reference/security/prebuilt-rules/rules/network/initial_access_react_server_components_rce_attempt
