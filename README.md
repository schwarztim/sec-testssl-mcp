# testssl MCP Server

[![MCP](https://img.shields.io/badge/MCP-compatible-green.svg)](https://modelcontextprotocol.io)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.3-blue.svg)](https://www.typescriptlang.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

A Model Context Protocol (MCP) server that provides SSL/TLS security testing capabilities using [testssl.sh](https://testssl.sh/). This server executes scans via SSH on a remote host (e.g., Kali Linux), making it ideal for security assessments and penetration testing workflows.

## Features

- **Comprehensive SSL/TLS Scanning** - Full protocol, cipher, and vulnerability analysis
- **Protocol Testing** - SSLv2, SSLv3, TLS 1.0, 1.1, 1.2, 1.3
- **Cipher Suite Analysis** - Test by category, protocol, or individual cipher patterns
- **Vulnerability Detection** - Heartbleed, POODLE, BEAST, CRIME, BREACH, DROWN, FREAK, Logjam, ROBOT, Sweet32, Lucky13, Ticketbleed, and more
- **Certificate Analysis** - Chain validation, expiry, key size, signature algorithm, SANs, revocation status
- **HTTP Security Headers** - HSTS, HPKP, X-Frame-Options, X-Content-Type-Options, CSP
- **Client Simulation** - Test compatibility with various browsers, mobile devices, and libraries
- **STARTTLS Support** - SMTP, IMAP, POP3, FTP, LDAP, MySQL, PostgreSQL, and more
- **MX Record Testing** - Bulk test all mail servers for a domain

## Prerequisites

- Node.js 18+
- SSH access to a host with [testssl.sh](https://github.com/testssl/testssl.sh) installed
- SSH key-based authentication configured (password-less SSH)

## Installation

```bash
git clone https://github.com/schwarztim/sec-testssl-mcp.git
cd sec-testssl-mcp
npm install
npm run build
```

## Configuration

Configure via environment variables:

| Variable | Default | Description |
|----------|---------|-------------|
| `KALI_HOST` | `kali` | SSH host alias or hostname for the remote machine |
| `TESTSSL_PATH` | `~/testssl.sh/testssl.sh` | Path to testssl.sh on the remote host |
| `SSH_TIMEOUT` | `300000` | SSH command timeout in milliseconds (5 min default) |

### Claude Desktop Configuration

Add to your Claude Desktop config (`~/.config/Claude/claude_desktop_config.json` on Linux or `~/Library/Application Support/Claude/claude_desktop_config.json` on macOS):

```json
{
  "mcpServers": {
    "testssl": {
      "command": "node",
      "args": ["/path/to/sec-testssl-mcp/dist/index.js"],
      "env": {
        "KALI_HOST": "kali",
        "TESTSSL_PATH": "~/testssl.sh/testssl.sh"
      }
    }
  }
}
```

## Available Tools

### testssl_scan
Run a comprehensive SSL/TLS scan against a target.

```json
{
  "target": "example.com:443",
  "severity": "HIGH",
  "fast": false,
  "ids_friendly": false,
  "ipv6": false
}
```

### testssl_protocols
Quick protocol-only scan (SSLv2, SSLv3, TLS 1.0-1.3).

```json
{
  "target": "example.com",
  "starttls": "smtp"
}
```

### testssl_ciphers
Test cipher suites - all, by category, by protocol, or pattern match.

```json
{
  "target": "example.com",
  "mode": "categories",
  "pattern": "AES256",
  "show_each": false
}
```

Modes:
- `all` - Test all ~370 ciphers individually
- `categories` - Group by strength (NULL, EXPORT, LOW, MEDIUM, HIGH)
- `per_protocol` - Group by TLS protocol version
- `pattern` - Match specific cipher pattern (e.g., "AES256", "RSA")

### testssl_vulns
Check for SSL/TLS vulnerabilities.

```json
{
  "target": "example.com",
  "specific": ["heartbleed", "poodle", "beast", "drown"],
  "ids_friendly": true
}
```

Supported vulnerabilities:
`heartbleed`, `ccs`, `ticketbleed`, `robot`, `renegotiation`, `crime`, `breach`, `poodle`, `fallback`, `sweet32`, `freak`, `drown`, `logjam`, `beast`, `lucky13`, `rc4`, `winshock`

### testssl_cert
Get detailed certificate information including chain validation and revocation status.

```json
{
  "target": "example.com",
  "phone_out": true
}
```

### testssl_headers
Check HTTP security headers (HSTS, CSP, X-Frame-Options, etc.).

```json
{
  "target": "https://example.com"
}
```

### testssl_server_defaults
Show server defaults: TLS extensions, session info, server preferences, cipher order.

### testssl_forward_secrecy
Evaluate forward secrecy (PFS) support and configuration.

### testssl_client_simulation
Simulate TLS handshakes with various clients (browsers, mobile devices, libraries).

### testssl_mx
Test all MX (mail server) records for a domain with STARTTLS.

```json
{
  "domain": "example.com"
}
```

### testssl_raw
Run testssl.sh with custom command-line options for advanced use cases.

```json
{
  "target": "example.com",
  "options": "--sneaky --wide --color 0"
}
```

### testssl_version
Show testssl.sh version and capabilities on the remote host.

## STARTTLS Protocols

For non-HTTPS services, use the `starttls` parameter with any of these protocols:
- `ftp`, `smtp`, `pop3`, `imap`, `xmpp`, `telnet`, `ldap`, `irc`, `lmtp`, `nntp`, `postgres`, `mysql`

## Severity Levels

Filter scan output by minimum severity: `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`

## IDS-Friendly Mode

Use `ids_friendly: true` to skip tests that might trigger intrusion detection systems:
- Heartbleed
- CCS Injection
- Ticketbleed
- ROBOT

## Example Usage

### Basic Website Scan
```
Scan example.com for SSL/TLS issues
```

### Check Specific Vulnerabilities
```
Check if example.com is vulnerable to Heartbleed and POODLE
```

### Mail Server Security
```
Test all mail servers for example.com domain
```

### Certificate Expiry Check
```
Get certificate details for example.com including revocation status
```

## Development

```bash
# Install dependencies
npm install

# Build TypeScript
npm run build

# Watch mode for development
npm run dev

# Run the server
npm start
```

## Resources

- [testssl.sh Official Website](https://testssl.sh/)
- [testssl.sh GitHub Repository](https://github.com/testssl/testssl.sh)
- [testssl.sh Documentation](https://testssl.sh/doc/testssl.1.html)
- [Model Context Protocol](https://modelcontextprotocol.io/)

## License

MIT License - see [LICENSE](LICENSE) for details.

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

## Security

This tool is designed for authorized security testing only. Always ensure you have permission before scanning any systems you do not own.
