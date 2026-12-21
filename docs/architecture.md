# Day 1 architecture
Synthetic Linux ISO-timestamp auth/syslog and Windows Security JSON exports -> parsers -> SQLite events -> YAML threshold correlation -> alerts and evidence -> FastAPI -> React queue.
Sources identify client and log file. Events retain original record and normalized fields. Alerts reference the successful login; alert_evidence links all contributing events. Cases begin untriaged. Agent runs reference cases and reserve fields for trace, model, token count and duration.
Day 1 supports the generated input formats only, not arbitrary legacy syslog or EVTX/XML. The rule groups by client, host, username and IP, requiring five failures within five minutes followed by success. No response actions are implemented. Ground truth is separate from detection input.
