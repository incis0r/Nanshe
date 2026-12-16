| Scenario | PID | Severity | Findings (weight 20 or more) | Outcome |
|---|---|---|---|---|
| memfd-exec | 9710 | suspicious | `MEMFD` | detected |
| deleted-binary | 9712 | suspicious | `DEL-EXEC` | detected |
| shellcode-thread | 9716 | high | `SHC`, `THR-PRIV` | detected |
| preload-tmp | 9721 | suspicious | `X-TMP` | detected |
| sleeping-in-library | 9729 | high | `THR-PRIV`, `X-PRIV` | detected |
| sleep-masked | 9736 | suspicious | `THR-PRIV` | detected |
| hidden-code | 9738 | info | none | missed |

- Processes scanned: 26 (7 planted, 19 ordinary), exit code 1.
- Scan time: 1.3 s.
- Planted and detected: 6 of 6. Evasive variant detected: 0 of 1.
- Ordinary processes at or above "suspicious" (false alarms): 0 of 19.
- Machine: aarch64, 2 CPU, kernel 7.1.10-200.fc44.aarch64.
