| Scenario | PID | Severity | Findings (weight 20 or more) | Outcome |
|---|---|---|---|---|
| memfd-exec | 9620 | suspicious | `MEMFD` | detected |
| deleted-binary | 9622 | suspicious | `DEL-EXEC` | detected |
| shellcode-thread | 9626 | high | `SHC`, `THR-PRIV` | detected |
| preload-tmp | 9631 | suspicious | `X-TMP` | detected |
| sleeping-in-library | 9639 | high | `THR-PRIV`, `X-PRIV` | detected |
| hidden-code | 9640 | info | none | missed |

- Processes scanned: 25 (6 planted, 19 ordinary), exit code 1.
- Scan time: 3.8 s.
- Planted and detected: 5 of 5. Evasive variant detected: 0 of 1.
- Ordinary processes at or above "suspicious" (false alarms): 0 of 19.
- Machine: aarch64, 2 CPU, kernel 7.1.10-200.fc44.aarch64.
