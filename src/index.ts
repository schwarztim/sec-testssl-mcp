#!/usr/bin/env node

import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
  Tool,
} from "@modelcontextprotocol/sdk/types.js";
import { exec } from "child_process";
import { promisify } from "util";

const execAsync = promisify(exec);

// Configuration
const KALI_HOST = process.env.KALI_HOST || "kali";
const SSH_TIMEOUT = parseInt(process.env.SSH_TIMEOUT || "300000"); // 5 minutes default
const TESTSSL_PATH = process.env.TESTSSL_PATH || "~/testssl.sh/testssl.sh";

// Helper to execute commands on Kali via SSH
async function sshExec(command: string, timeout: number = SSH_TIMEOUT): Promise<{ stdout: string; stderr: string }> {
  const sshCommand = `ssh -o ConnectTimeout=10 -o StrictHostKeyChecking=no ${KALI_HOST} "${command.replace(/"/g, '\\"')}"`;

  try {
    const result = await execAsync(sshCommand, {
      maxBuffer: 50 * 1024 * 1024, // 50MB buffer for large outputs
      timeout
    });
    return result;
  } catch (error: any) {
    if (error.stdout || error.stderr) {
      return { stdout: error.stdout || "", stderr: error.stderr || error.message };
    }
    throw error;
  }
}

// Parse testssl JSON output
function parseTestsslJson(output: string): any {
  try {
    // Find JSON content in output (may have other text around it)
    const jsonMatch = output.match(/\[[\s\S]*\]|\{[\s\S]*\}/);
    if (jsonMatch) {
      return JSON.parse(jsonMatch[0]);
    }
    return { raw_output: output };
  } catch {
    return { raw_output: output };
  }
}

// Tool definitions
const tools: Tool[] = [
  {
    name: "testssl_scan",
    description: "Run a comprehensive SSL/TLS scan against a target. Tests protocols, ciphers, vulnerabilities, and certificates.",
    inputSchema: {
      type: "object",
      properties: {
        target: {
          type: "string",
          description: "Target hostname, IP address, or URL to scan (e.g., 'example.com', 'example.com:8443')"
        },
        starttls: {
          type: "string",
          enum: ["ftp", "smtp", "pop3", "imap", "xmpp", "telnet", "ldap", "irc", "lmtp", "nntp", "postgres", "mysql"],
          description: "Use STARTTLS for the specified protocol"
        },
        severity: {
          type: "string",
          enum: ["LOW", "MEDIUM", "HIGH", "CRITICAL"],
          description: "Only report findings at or above this severity level"
        },
        fast: {
          type: "boolean",
          description: "Skip some time-consuming tests for faster results",
          default: false
        },
        ids_friendly: {
          type: "boolean",
          description: "Skip tests that might trigger IDS/IPS (Heartbleed, CCS Injection, etc.)",
          default: false
        },
        ipv6: {
          type: "boolean",
          description: "Also check IPv6 addresses",
          default: false
        }
      },
      required: ["target"]
    }
  },
  {
    name: "testssl_protocols",
    description: "Test supported SSL/TLS protocols (SSLv2, SSLv3, TLS 1.0, 1.1, 1.2, 1.3). Quick protocol-only scan.",
    inputSchema: {
      type: "object",
      properties: {
        target: {
          type: "string",
          description: "Target hostname, IP address, or URL to scan"
        },
        starttls: {
          type: "string",
          enum: ["ftp", "smtp", "pop3", "imap", "xmpp", "telnet", "ldap", "irc", "lmtp", "nntp", "postgres", "mysql"],
          description: "Use STARTTLS for the specified protocol"
        }
      },
      required: ["target"]
    }
  },
  {
    name: "testssl_ciphers",
    description: "Test cipher suites supported by the target. Can test all ciphers, by category, or by protocol.",
    inputSchema: {
      type: "object",
      properties: {
        target: {
          type: "string",
          description: "Target hostname, IP address, or URL to scan"
        },
        mode: {
          type: "string",
          enum: ["all", "categories", "per_protocol", "pattern"],
          description: "all: test all ~370 ciphers, categories: test by strength category, per_protocol: group by protocol, pattern: test specific cipher pattern",
          default: "categories"
        },
        pattern: {
          type: "string",
          description: "Cipher pattern to match (only used with mode='pattern', e.g., 'AES256', 'RSA')"
        },
        starttls: {
          type: "string",
          enum: ["ftp", "smtp", "pop3", "imap", "xmpp", "telnet", "ldap", "irc", "lmtp", "nntp", "postgres", "mysql"],
          description: "Use STARTTLS for the specified protocol"
        },
        show_each: {
          type: "boolean",
          description: "Show status for each cipher tested (not just successful ones)",
          default: false
        }
      },
      required: ["target"]
    }
  },
  {
    name: "testssl_vulns",
    description: "Check for SSL/TLS vulnerabilities: Heartbleed, POODLE, BEAST, CRIME, BREACH, DROWN, FREAK, Logjam, ROBOT, Sweet32, Lucky13, RC4, Ticketbleed, and more.",
    inputSchema: {
      type: "object",
      properties: {
        target: {
          type: "string",
          description: "Target hostname, IP address, or URL to scan"
        },
        specific: {
          type: "array",
          items: {
            type: "string",
            enum: ["heartbleed", "ccs", "ticketbleed", "robot", "renegotiation", "crime", "breach", "poodle", "fallback", "sweet32", "freak", "drown", "logjam", "beast", "lucky13", "rc4", "winshock"]
          },
          description: "Test only specific vulnerabilities (default: test all)"
        },
        starttls: {
          type: "string",
          enum: ["ftp", "smtp", "pop3", "imap", "xmpp", "telnet", "ldap", "irc", "lmtp", "nntp", "postgres", "mysql"],
          description: "Use STARTTLS for the specified protocol"
        },
        ids_friendly: {
          type: "boolean",
          description: "Skip tests that might trigger IDS/IPS",
          default: false
        }
      },
      required: ["target"]
    }
  },
  {
    name: "testssl_cert",
    description: "Get detailed certificate information: issuer, validity, key size, signature algorithm, SANs, trust chain, revocation status.",
    inputSchema: {
      type: "object",
      properties: {
        target: {
          type: "string",
          description: "Target hostname, IP address, or URL to scan"
        },
        starttls: {
          type: "string",
          enum: ["ftp", "smtp", "pop3", "imap", "xmpp", "telnet", "ldap", "irc", "lmtp", "nntp", "postgres", "mysql"],
          description: "Use STARTTLS for the specified protocol"
        },
        phone_out: {
          type: "boolean",
          description: "Check certificate revocation status via CRL/OCSP (makes external connections)",
          default: false
        }
      },
      required: ["target"]
    }
  },
  {
    name: "testssl_headers",
    description: "Check HTTP security headers: HSTS, HPKP, X-Frame-Options, X-Content-Type-Options, CSP, and more.",
    inputSchema: {
      type: "object",
      properties: {
        target: {
          type: "string",
          description: "Target hostname, IP address, or URL to scan"
        }
      },
      required: ["target"]
    }
  },
  {
    name: "testssl_server_defaults",
    description: "Show server defaults: TLS extensions, session info, server preferences, cipher order.",
    inputSchema: {
      type: "object",
      properties: {
        target: {
          type: "string",
          description: "Target hostname, IP address, or URL to scan"
        },
        starttls: {
          type: "string",
          enum: ["ftp", "smtp", "pop3", "imap", "xmpp", "telnet", "ldap", "irc", "lmtp", "nntp", "postgres", "mysql"],
          description: "Use STARTTLS for the specified protocol"
        }
      },
      required: ["target"]
    }
  },
  {
    name: "testssl_forward_secrecy",
    description: "Evaluate forward secrecy (PFS) support and configuration.",
    inputSchema: {
      type: "object",
      properties: {
        target: {
          type: "string",
          description: "Target hostname, IP address, or URL to scan"
        },
        starttls: {
          type: "string",
          enum: ["ftp", "smtp", "pop3", "imap", "xmpp", "telnet", "ldap", "irc", "lmtp", "nntp", "postgres", "mysql"],
          description: "Use STARTTLS for the specified protocol"
        }
      },
      required: ["target"]
    }
  },
  {
    name: "testssl_client_simulation",
    description: "Simulate TLS handshakes with various clients (browsers, mobile devices, libraries) to test compatibility.",
    inputSchema: {
      type: "object",
      properties: {
        target: {
          type: "string",
          description: "Target hostname, IP address, or URL to scan"
        },
        starttls: {
          type: "string",
          enum: ["ftp", "smtp", "pop3", "imap", "xmpp", "telnet", "ldap", "irc", "lmtp", "nntp", "postgres", "mysql"],
          description: "Use STARTTLS for the specified protocol"
        }
      },
      required: ["target"]
    }
  },
  {
    name: "testssl_mx",
    description: "Test all MX (mail server) records for a domain with STARTTLS.",
    inputSchema: {
      type: "object",
      properties: {
        domain: {
          type: "string",
          description: "Domain to test MX records for (e.g., 'example.com')"
        }
      },
      required: ["domain"]
    }
  },
  {
    name: "testssl_raw",
    description: "Run ${TESTSSL_PATH} with custom command-line options for advanced use cases.",
    inputSchema: {
      type: "object",
      properties: {
        target: {
          type: "string",
          description: "Target hostname, IP address, or URL to scan"
        },
        options: {
          type: "string",
          description: "Additional ${TESTSSL_PATH} command-line options (e.g., '--sneaky --wide --color 0')"
        }
      },
      required: ["target"]
    }
  },
  {
    name: "testssl_version",
    description: "Show ${TESTSSL_PATH} version and capabilities on the Kali host.",
    inputSchema: {
      type: "object",
      properties: {}
    }
  }
];

// Tool implementations
async function handleToolCall(name: string, args: any): Promise<any> {
  const baseFlags = "--quiet --color 0 --jsonfile-pretty /dev/stdout";

  switch (name) {
    case "testssl_scan": {
      const { target, starttls, severity, fast, ids_friendly, ipv6 } = args;
      let flags = baseFlags;
      if (starttls) flags += ` --starttls ${starttls}`;
      if (severity) flags += ` --severity ${severity}`;
      if (fast) flags += " --fast";
      if (ids_friendly) flags += " --ids-friendly";
      if (ipv6) flags += " -6";

      const { stdout, stderr } = await sshExec(`${TESTSSL_PATH} ${flags} '${target}'`);
      return {
        target,
        results: parseTestsslJson(stdout),
        warnings: stderr || undefined
      };
    }

    case "testssl_protocols": {
      const { target, starttls } = args;
      let flags = `${baseFlags} --protocols`;
      if (starttls) flags += ` --starttls ${starttls}`;

      const { stdout, stderr } = await sshExec(`${TESTSSL_PATH} ${flags} '${target}'`);
      return {
        target,
        results: parseTestsslJson(stdout),
        warnings: stderr || undefined
      };
    }

    case "testssl_ciphers": {
      const { target, mode, pattern, starttls, show_each } = args;
      let flags = baseFlags;

      switch (mode) {
        case "all":
          flags += " --each-cipher";
          break;
        case "per_protocol":
          flags += " --cipher-per-proto";
          break;
        case "pattern":
          if (pattern) flags += ` --single-cipher '${pattern}'`;
          else flags += " --std";
          break;
        case "categories":
        default:
          flags += " --std";
      }

      if (starttls) flags += ` --starttls ${starttls}`;
      if (show_each) flags += " --show-each";

      const { stdout, stderr } = await sshExec(`${TESTSSL_PATH} ${flags} '${target}'`);
      return {
        target,
        mode: mode || "categories",
        results: parseTestsslJson(stdout),
        warnings: stderr || undefined
      };
    }

    case "testssl_vulns": {
      const { target, specific, starttls, ids_friendly } = args;
      let flags = baseFlags;

      if (specific && specific.length > 0) {
        const vulnFlags: Record<string, string> = {
          heartbleed: "--heartbleed",
          ccs: "--ccs-injection",
          ticketbleed: "--ticketbleed",
          robot: "--robot",
          renegotiation: "--renegotiation",
          crime: "--crime",
          breach: "--breach",
          poodle: "--poodle",
          fallback: "--tls-fallback",
          sweet32: "--sweet32",
          freak: "--freak",
          drown: "--drown",
          logjam: "--logjam",
          beast: "--beast",
          lucky13: "--lucky13",
          rc4: "--rc4",
          winshock: "--winshock"
        };
        for (const vuln of specific) {
          if (vulnFlags[vuln]) flags += ` ${vulnFlags[vuln]}`;
        }
      } else {
        flags += " --vulnerable";
      }

      if (starttls) flags += ` --starttls ${starttls}`;
      if (ids_friendly) flags += " --ids-friendly";

      const { stdout, stderr } = await sshExec(`${TESTSSL_PATH} ${flags} '${target}'`);
      return {
        target,
        vulnerabilities_tested: specific || "all",
        results: parseTestsslJson(stdout),
        warnings: stderr || undefined
      };
    }

    case "testssl_cert": {
      const { target, starttls, phone_out } = args;
      let flags = `${baseFlags} --server-defaults`;
      if (starttls) flags += ` --starttls ${starttls}`;
      if (phone_out) flags += " --phone-out";

      const { stdout, stderr } = await sshExec(`${TESTSSL_PATH} ${flags} '${target}'`);
      return {
        target,
        certificate_info: parseTestsslJson(stdout),
        warnings: stderr || undefined
      };
    }

    case "testssl_headers": {
      const { target } = args;
      const flags = `${baseFlags} --headers`;

      const { stdout, stderr } = await sshExec(`${TESTSSL_PATH} ${flags} '${target}'`);
      return {
        target,
        headers: parseTestsslJson(stdout),
        warnings: stderr || undefined
      };
    }

    case "testssl_server_defaults": {
      const { target, starttls } = args;
      let flags = `${baseFlags} --server-defaults --server-preference`;
      if (starttls) flags += ` --starttls ${starttls}`;

      const { stdout, stderr } = await sshExec(`${TESTSSL_PATH} ${flags} '${target}'`);
      return {
        target,
        server_info: parseTestsslJson(stdout),
        warnings: stderr || undefined
      };
    }

    case "testssl_forward_secrecy": {
      const { target, starttls } = args;
      let flags = `${baseFlags} --forward-secrecy`;
      if (starttls) flags += ` --starttls ${starttls}`;

      const { stdout, stderr } = await sshExec(`${TESTSSL_PATH} ${flags} '${target}'`);
      return {
        target,
        forward_secrecy: parseTestsslJson(stdout),
        warnings: stderr || undefined
      };
    }

    case "testssl_client_simulation": {
      const { target, starttls } = args;
      let flags = `${baseFlags} --client-simulation`;
      if (starttls) flags += ` --starttls ${starttls}`;

      const { stdout, stderr } = await sshExec(`${TESTSSL_PATH} ${flags} '${target}'`);
      return {
        target,
        client_simulations: parseTestsslJson(stdout),
        warnings: stderr || undefined
      };
    }

    case "testssl_mx": {
      const { domain } = args;
      const flags = `${baseFlags} --mx`;

      const { stdout, stderr } = await sshExec(`${TESTSSL_PATH} ${flags} '${domain}'`, SSH_TIMEOUT * 2);
      return {
        domain,
        mx_results: parseTestsslJson(stdout),
        warnings: stderr || undefined
      };
    }

    case "testssl_raw": {
      const { target, options } = args;
      const flags = `${baseFlags} ${options || ""}`;

      const { stdout, stderr } = await sshExec(`${TESTSSL_PATH} ${flags} '${target}'`);
      return {
        target,
        options,
        results: parseTestsslJson(stdout),
        warnings: stderr || undefined
      };
    }

    case "testssl_version": {
      const { stdout, stderr } = await sshExec("${TESTSSL_PATH} --version 2>&1 || ${TESTSSL_PATH} -b 2>&1");
      return {
        kali_host: KALI_HOST,
        version_info: stdout,
        errors: stderr || undefined
      };
    }

    default:
      throw new Error(`Unknown tool: ${name}`);
  }
}

// Create and run server
async function main() {
  const server = new Server(
    {
      name: "testssl-mcp",
      version: "1.0.0",
    },
    {
      capabilities: {
        tools: {},
      },
    }
  );

  // List tools handler
  server.setRequestHandler(ListToolsRequestSchema, async () => {
    return { tools };
  });

  // Call tool handler
  server.setRequestHandler(CallToolRequestSchema, async (request) => {
    const { name, arguments: args } = request.params;

    try {
      const result = await handleToolCall(name, args || {});
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(result, null, 2),
          },
        ],
      };
    } catch (error: any) {
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify({
              error: error.message,
              details: error.stderr || error.stdout || undefined
            }, null, 2),
          },
        ],
        isError: true,
      };
    }
  });

  // Connect transport
  const transport = new StdioServerTransport();
  await server.connect(transport);

  console.error("testssl MCP server running on stdio");
}

main().catch((error) => {
  console.error("Fatal error:", error);
  process.exit(1);
});
