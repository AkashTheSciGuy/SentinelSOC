\# Changelog



All notable SentinelSOC changes are documented here.



\## \[1.0.0] - 2026-12-25



\### Added



\- Windows and Linux security log ingestion.

\- Synthetic dataset containing 20,000 events.

\- Rule-based detection of four planted security incidents.

\- Local Qwen2.5 3B investigation agent using Ollama.

\- Four bounded read-only investigation tools.

\- Structured verdict and evidence validation.

\- Analyst dashboard and security case management.

\- Evidence timeline and investigation trace viewer.

\- Analyst assignment, comments, review, and case closure.

\- Daily HTML security reporting.

\- Analyst authentication and session management.

\- Login rate limiting and protected API endpoints.

\- Centralized environment-based configuration.

\- Windows installation and launch scripts.

\- Docker Compose deployment configuration.

\- Automated evaluation and performance reporting.

\- Installation and troubleshooting documentation.



\### Improved



\- Handling of duplicate and unsupported tool requests.

\- Enforcement of model turn limits.

\- Evidence-based investigation prompts.

\- Preservation of successful verdicts after failed investigations.

\- Protection of analyst-reviewed case evidence.

\- Local investigation script compatibility with API authentication.



\### Validation



\- 31 automated tests passed.

\- 20,000 synthetic events processed.

\- Four of four planted incidents detected.

\- Four correct stored suspicious verdicts.

\- Eight successful investigations across twelve attempts.

\- Mean successful investigation latency of 7.96 seconds.



\### Known Limitations



\- Synthetic evaluation dataset.

\- Positive-only AI evaluation.

\- Occasional malformed model-generated JSON.

\- Docker deployment not verified.

\- Clean-machine installation not verified.

\- Native frontend uses a development server.


## \[1.0.1] - 2026-12-25



\### Changed

\- Redesigned the frontend using warm charcoal, bone and ochre.

\- Introduced locally bundled Newsreader, Inter and IBM Plex Mono fonts.

\- Refined dashboard, authentication and investigation interfaces.

\- Preserved existing application functionality and API integrations.



\### Maintenance

\- Excluded local demonstration recordings from version control.

\- Published the source code and development history to GitHub.

