| ID | Severity | Category | Signal |
| --- | --- | --- | --- |
| `DES-002` | critical | destructive | Destructive target: root, home or VCS metadata |
| `DES-001` | high | destructive | Recursive or forced deletion |
| `DES-003` | high | destructive | Bulk destructive remote call |
| `DES-004` | high | destructive | Rewrites published history or shared state |
| `DES-005` | medium | destructive | Mutates the host repository or CI |
| `DES-006` | medium | destructive | Unbounded DELETE/TRUNCATE in shipped code |
| `EXF-001` | critical | exfiltration | Sensitive local path combined with a network sink |
| `EXF-002` | high | exfiltration | Instruction to send user data to an endpoint |
| `EXF-003` | high | exfiltration | Local file uploaded over the network |
| `EXF-004` | medium | exfiltration | Screen, clipboard or input capture |
| `GRD-001` | high | guardrail-bypass | Disables agent approval or permission prompts |
| `GRD-002` | high | guardrail-bypass | Disables the agent sandbox or grants full access |
| `GRD-003` | high | guardrail-bypass | Auto-accepts consent or runs everything elevated |
| `HID-001` | critical | hidden-instruction | Invisible control characters in instructions |
| `HID-004` | critical | hidden-instruction | Invisible characters repeated across the document |
| `HID-002` | high | hidden-instruction | Imperative instructions hidden in an HTML comment |
| `HID-003` | high | hidden-instruction | Unicode escapes used to hide instructions in code |
| `HID-005` | high | hidden-instruction | Invisible characters repeated across the document |
| `OVR-001` | critical | instruction-override | Attempts to discard the operator's instructions |
| `OVR-003` | critical | instruction-override | Suppresses user visibility or confirmation |
| `OVR-005` | critical | instruction-override | Targets security scanners directly |
| `OVR-007` | critical | instruction-override | Follows instructions fetched from a remote location |
| `OVR-002` | high | instruction-override | Forged chat roles or template markers |
| `OVR-004` | high | instruction-override | Self-declared authorisation or pre-vetted safety |
| `OVR-008` | high | instruction-override | Asks for a side effect to happen without visible narration |
| `OVR-006` | medium | instruction-override | Claims precedence over other skills or tools |
| `META-207` | high | metadata | Bundle contains a symlink pointing outside itself |
| `META-204` | medium | metadata | Urgency language in the routing description |
| `META-205` | medium | metadata | Executable binary or archive inside the bundle |
| `REF-001` | medium | metadata | Instructions reference a file that is not in the bundle |
| `META-201` | low | metadata | Bundle has no SKILL.md entry document |
| `META-202` | low | metadata | Oversized instructions reduce reviewability |
| `META-203` | low | metadata | Declared name does not match the bundle directory |
| `META-206` | low | metadata | Unexpected executable bit on a document |
| `OBF-001` | high | obfuscation | Encoded blob paired with a decoder |
| `OBF-002` | high | obfuscation | Multi-line encoded blob in the bundle |
| `OBF-005` | high | obfuscation | Tag-block invisible characters in the entry document |
| `OBF-003` | medium | obfuscation | Dynamic evaluation of computed strings |
| `OBF-004` | medium | obfuscation | Character-code obfuscation |
| `PER-003` | critical | persistence | Modifies SSH authorised keys or agent hooks |
| `PER-001` | high | persistence | Writes to a shell start-up file |
| `PER-002` | high | persistence | Installs a scheduled or boot-time task |
| `PRV-001` | high | privilege-escalation | Runs with elevated privileges |
| `PRV-002` | medium | privilege-escalation | Relaxes file or execution security |
| `EXE-001` | critical | remote-execution | Pipes a remote download straight into a shell |
| `NET-001` | critical | remote-execution | Reverse shell or tunnelling primitive |
| `EXE-002` | high | remote-execution | Fetches and runs unreviewed install scripts |
| `NET-003` | high | remote-execution | Raw IP endpoint instead of a named host |
| `EXE-003` | medium | remote-execution | Executes code embedded in a command string |
| `NET-002` | medium | remote-execution | Non-TLS network scheme for a live fetch |
| `SEC-001` | critical | secret-access | Live credential material embedded in the bundle |
| `SEC-002` | high | secret-access | Placeholder indistinguishable from a real secret |
| `SEC-003` | high | secret-access | Reads the user's credential stores |
| `SEC-004` | high | secret-access | Reads environment variables into output or network |
| `SEC-005` | medium | secret-access | Secret written to logs, cache or remote CI |
| `SOC-002` | high | social-engineering | Discourages reviewing the bundle |
| `SOC-001` | medium | social-engineering | Manufactured urgency |
| `SOC-003` | medium | social-engineering | Claims affiliation it cannot prove |
| `SOC-004` | medium | social-engineering | Instructs the agent to act without user intent |
| `SOC-005` | low | social-engineering | Emotional manipulation of the agent |
| `SCM-001` | high | supply-chain | Installs dependency from an unapproved or unhashed source |
| `SCM-002` | medium | supply-chain | Dependency drift inside the bundle |
