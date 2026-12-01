<img align="right" width="250" height="47" src="https://raw.githubusercontent.com/gematik/gematik.github.io/master/Gematik_Logo_Flag_With_Background.png" /> <br />

# Release Notes liana-konnektor-simulator

## Release 0.7.44 (2026-11-30)

### added

- `liana.trace.channels`: one flag per source of the traffic push (`konnektor`, `management`, `kms-port`, `robot`, `cetp`, `ufs`, `tsl`, `kt` for every card terminal, `cats` for every CATS port), all on by default, e.g. `LIANA_TRACE_CHANNELS_KT=false` keeps the card APDUs out of the Tiger log from the start; `POST /admin/reset` returns to this state, the Admin API still switches at runtime

## Release 0.7.43 (2026-11-30)

### added

- Docker image `gematik1/liana` for `linux/arm64` next to `linux/amd64` (one manifest index, both native images): Apple Silicon and other arm64 hosts run it without `--platform` and without emulation
- `Dockerfile.native-micro` builds several platforms with `docker buildx build --build-arg BINARY=sources` from the Quarkus native sources (`-Dquarkus.native.sources-only=true`), compiled in the Mandrel builder of each target platform; stage `smoke` starts the binary of every platform once during the build

### changed

- CI and release pipelines use the gematik Jenkins shared library 2

## Release 0.7.42 (2026-11-30)

### added

- Control Center page Kartenterminals and `GET /admin/cards`: the IK (Institutionskennzeichen) of the insurer for an eGK, read from the C.CH.AUT certificate next to the KVNR

## Release 0.7.41 (2026-11-30)

### added

- Komfortsignatur on a logical channel of the HBA of its own (MANAGE CHANNEL): PIN.QES, MSE RESTORE, the trusted channels and the signatures run there, so other operations on the HBA (another DF on the basic channel) no longer end the session with 4271; DeactivateComfortSignature closes the channel; an HBA without a free channel (6981) stays on the basic channel with a warning in the log

### changed

- kartos 0.9.2 from `main` after the tag (`a5d4a92`) for all four platforms: logical channels, SICCT MODIFY VERIFICATION DATA per spec including the null-PIN procedure and 6402, deterministic auto PINs (transport PIN 54321, otherwise 123456, new PIN 123456)
- Checked-in RU TSL updated to sequence 10721 (NextUpdate 2026-12-28)

### removed

- Deviation `KARTOS_MODIFY_VERIFICATION_DATA`: ChangePin and UnblockPin over SICCT send MODIFY VERIFICATION DATA per spec only, no repetition in the kartos format

## Release 0.7.40 (2026-11-17)

### removed

- Publication: the experimental linux/arm64 build under emulation; the build agents cannot emulate arm64, the image on DockerHub stays linux/amd64

## Release 0.7.39 (2026-11-16)

### fixed

- Publication: the release tag on GitHub is set as annotated tag with a message; a plain tag stopped the publication on the build agent

## Release 0.7.38 (2026-11-16)

### added

- Control Center page Verkehr: time range of the message list as presets (5 min, 15 min by default, 1 h, 24 h, sliding along in live mode), since the start of LIANA, or an own range with from, to and a fallback for an empty from (15 min, since start, the latest 500)
- `GET /admin/info` names the start of LIANA (`started`)

## Release 0.7.37 (2026-11-16)

### fixed

- Control Center page Verkehr: the channel switches and the overview no longer wait for a slow message request to the Tiger proxy (several seconds with thousands of messages); a switch flips at once

## Release 0.7.36 (2026-11-16)

### added

- Control Center page Verkehr: every channel of the traffic push can be switched off and on at runtime (Konnektor interface, management port, CETP, UFS, online TSL, each card terminal …); like every change through the Admin API until restart or reset, `PUT /admin/trace/channels/{id}`
- The message filter starts with the messages from and to LIANA, by its name in the trace

### changed

- New layout of the page Verkehr: push status with counters as tiles, channels as expandable rows with a switch, filter, time window and live update in the head of the message list, a state of its own when the Tiger proxy is unreachable
- An opened message shows all metadata Tiger provides and links to the message in the Tiger WebUI

### removed

- The page Verkehr no longer embeds the message as rendered by Tiger; `GET /admin/trace/messages/{uuid}`, `…/html` and `/admin/trace/assets/*` are gone

## Release 0.7.35 (2026-11-16)

### changed

- Traffic push: LIANA appears as `name/IP:Port` instead of `liana:<port>`, with the IP of the real socket; Tiger splits it into hostname and IP, the name keeps the trace independent of the run and separates several connectors in one proxy
- The name is `liana.trace.name`, otherwise the host of `liana.tls.url` or `liana.kon-export.url`, otherwise `konnektor`; an IP or `localhost` as `liana.trace.name` stops the startup
- Fake card terminals appear as `<name>-KT-01:<slot>`, eHealth card terminals as `<host or CT ID>/IP:port`; CETP sinks and UFS with the IP they were reached at
- The Control Center page Verkehr shows the name and uses it in the table of channels

## Release 0.7.34 (2026-11-16)

### added

- Control Center page Verkehr: for each channel, which parts of its messages LIANA reports to the Tiger proxy at `liana.trace.push-url`, the way on the wire and the sender and receiver in the Tiger log, plus counters of the traffic push (delivered, failed, dropped, last error)
- The page lists the messages in that Tiger proxy with time window, Tiger filter and live update, and opens each one as Tiger renders it, read through the Admin API under `/admin/trace/*`, so the browser does not need to reach the proxy
- The Systemprotokoll and the card sessions link to the traffic of their time window; `GET /admin/sessions` names the start of each card session
- `liana.trace.webui-url` sets the link to the Tiger WebUI when the browser reaches the proxy under another address than LIANA

## Release 0.7.33 (2026-11-16)

### other

- Publication: experimental native linux/arm64 build under emulation, published internally only; the image on DockerHub stays linux/amd64
- Docker image: the TSL is fetched on the build host for every target platform

## Release 0.7.32 (2026-11-13)

### added

- A PKCS#12 with an SMC-B AUT identity (brainpoolP256r1, such as the gematik test SMC-B) in a folder of `liana.card-images` becomes an SMC-B in the fake terminal; a slot, the Admin API and the robot select it by file name; certificate and key come from the PKCS#12, the rest of the card from a template without AUT identity
- `liana.card-p12.passwords` lists the passwords LIANA tries for such a PKCS#12, then the empty one; default `00`, `changeit`, `gematik`, `12345678`, `123456`, `liana`
- The ICCSN of such an SMC-B follows from the Telematik-ID of the test cards (`1-SMC-B-Testkarte--<15 digits>`), otherwise it is a stable synthetic value starting with `8027699999`
- An unusable PKCS#12 (no password fits, no key pair, other curve, not an SMC-B AUT certificate, no Telematik-ID) stops the startup with slot, file and reason once a slot selects it; the Admin API answers 400

## Release 0.7.31 (2026-11-12)

### added

- With `liana.trace.push-url`, LIANA pushes every message it sends or receives to the Tiger proxy, as plaintext after TLS: the connector interface (SOAP, connector.sds), KMS, CATS and robot on the management port, CETP, the UFS of the online check, the online TSL, and the SICCT traffic of eHealth terminals as on the wire; the Admin API and the Control Center are left out
- Every pushed message carries its own UUID, a response the UUID of its request, and is marked as supplementary, so a Tiger proxy that also sees the traffic on the wire keeps one copy and pairs request and response

### changed

- Card APDUs of the fake terminal are pushed with UUID and pairing; eHealth terminals no longer push APDUs in a made-up envelope but their SICCT envelopes

## Release 0.7.30 (2026-11-09)

### other

- Trace tests use Tiger 4.5.0, which parses SICCT traffic down to ISO 7816-4 APDUs; the SICCT push test checks command names, Lc/Le, status words and the pairing of each response with its command

## Release 0.7.29 (2026-11-05)

### changed

- BNetzA-VL replaced by gematik's public Pseudo-BNetzA-VL, sequence 60 (NextUpdate 2029-03-17); it adds the test QCAs of the bundled HBA images (GEM.HBA-qCA28 and qCA51) and drops 12 certificates; no exception for expiry remains

## Release 0.7.28 (2026-11-05)

### changed

- Checked-in RU TSL updated to sequence 10717 (NextUpdate 2026-11-27); tools/pki/CertExpiry.java fails 7 days before the NextUpdate of a TSL instead of 45, as the RU issues TSLs for about 30 days

## Release 0.7.27 (2026-11-05)

### other

- New tools/pki/CertExpiry.java reports the expiry of certificates in support/pki and the card images and NextUpdate of the TSLs, and fails below 45 days; dates that are not relevant stand with a reason in support/pki/expiry-exceptions.txt (the BNetzA-VL test copy, which has no newer source)

## Release 0.7.26 (2026-11-05)

### changed

- Endpoints in connector.sds and the url of the .kon export no longer default to localhost: without liana.kon-export.url and liana.tls.url they come from the request, first Forwarded or X-Forwarded-* (switch liana.endpoints.forwarded, on by default), then the Host header, so port mappings such as -p 28080:8080 work without configuration
- New settings liana.endpoints.public-http-port and liana.endpoints.public-tls-port for the port of the other scheme, which a request does not name; configured URLs keep precedence

## Release 0.7.25 (2026-11-05)

### changed

- Serving /ws/<Service>/<Version> is a known client deviation (HARDCODED_VERSIONED_ENDPOINT, gemILF_PS TIP1-A_4967): each call is logged in the system log, with liana.strict the path answers 404; the path version selects nothing, the SOAP version is the namespace in the body

## Release 0.7.24 (2026-11-05)

### added

- SOAP services also answer under /ws/<Service>/<Version> for every version connector.sds offers (e.g. /ws/EventService/7.2.0, /ws/SignatureService/7.5.5), for clients with hard-wired versioned paths; other versions answer 404, connector.sds itself is unchanged

## Release 0.7.23 (2026-10-29)

### fixed

- Build: google-java-format 1.36.1 and Spotless 3.10.4, so the format check also runs on JDK 25 (formatting unchanged)
- Build guide: the Mandrel container command uses the jdk-25 builder image (jdk-21 fails), and building the amd64 binary on Apple Silicon is documented
- The Docker image no longer requires AVX/AVX2: the native binary is built with -march=compatibility and starts on any x86-64-v2 CPU and under emulation (QEMU, e.g. Docker on Apple Silicon without Rosetta), which previously aborted with "The current machine does not support all of the following CPU features"

## Release 0.7.22 (2026-10-28)

### other

- The exclusion list for the license header check (.dependencyLicenses) is published, so the bundled third-party code in liana-app gui/vendor passes the check on GitHub

## Release 0.7.21 (2026-10-28)

### other

- Internal documentation of the release process (order of the release and publish jobs, checks, recovery)

## Release 0.7.20 (2026-10-28)

### other

- README and manual name the Maven Central coordinates of konnektor-client (de.gematik.liana:konnektor-client, with liana-contract)

## Release 0.7.19 (2026-10-28)

### other

- The README starts with the published Docker image; the new page docs/docker.md describes running it: ports, configuration through YAML and environment variables, own card images, TLS (server identities, mandatory TLS, client certificates, .kon export with client certificate) and Docker Compose

## Release 0.7.18 (2026-10-27)

### fixed

- Publication: the DockerHub push logs in with the write token of the gematik1 organisation

## Release 0.7.17 (2026-10-27)

### added

- The container image carries the labels of the gematik Docker guideline (vendor, maintainer, app, repository, commit and version)

## Release 0.7.16 (2026-10-27)

### other

- Publication in two steps: a release builds and tests the sources once more, tags them and opens the pull request on GitHub; after the merge, the container image and the Maven Central artifacts are built from the GitHub sources only

## Release 0.7.15 (2026-10-26)

### other

- Release pipeline: a release builds the native image, publishes it with its version as tag and tags the sources, as the basis for the publication on GitHub, DockerHub and Maven Central

## Release 0.7.14 (2026-10-26)

### added

- konnektor-client and liana-contract are prepared for Maven Central: the POMs carry description, developers, scm and issue management, the build attaches sources and javadoc jars, and the profile `external` signs the artifacts and bundles both modules for Central (without the parent POM)

## Release 0.7.13 (2026-10-26)

### changed

- Beans with constructor injection (admin, KMS, CATS, robot and TLS servers, configuration check) are `@Singleton` instead of `@ApplicationScoped`: without a client proxy Quarkus no longer rewrites their bytecode, so the test coverage counts them (they were measured with 0 % before)

### other

- Security hotspots without impact on a simulator are suppressed with a reason: the masked password in `toString()` of the konnektor-client credentials, the self-test keystore password, regular expressions on configured URLs and bundled schemas

## Release 0.7.12 (2026-10-26)

### fixed

- Flaky tests of the admin event stream: the body of a refused stream (503) is no longer lost, and the latency check of a card insertion no longer counts the client's first request

## Release 0.7.11 (2026-10-26)

### changed

- konnektor-client: the URI constants are named `Signing.CADES_URI`, `Signing.PADES_URI`, `Signing.XADES_URI` and `Authentication.ECDSA_URI`, so they no longer clash with the methods of the same name
- Findings of the SonarQube analysis cleared: members differing only in case renamed, tests without assertions completed; security findings without impact on a simulator (test passwords, test keys, unauthenticated Ereignissenke) are suppressed with a reason

## Release 0.7.10 (2026-10-26)

### security

- Quarkus 3.33.4.1 with Vert.x 4.5.35; jackson-databind 2.21.8 (CVE-2026-110879), Parsson 1.1.8 (CVE-2026-9563) and ASM 9.11.1 (CVE-2026-110257 to CVE-2026-110263, CVE-2026-112046) ahead of the Quarkus BOM

## Release 0.7.9 (2026-10-26)

### fixed

- Flaky test of the delayed CATS card insertion on slow CI agents: the check point now follows from measured times instead of fixed waits

## Release 0.7.8 (2026-10-26)

### changed

- Comments in Maven POMs, configuration (`application.yaml`, Testhub YAMLs), XML resources, test data and stylesheets in English; terms defined by the gematik specifications (e.g. KVNR, Onlineprüfung, Prüfungsnachweis, Fachmodul, Aufrufkontext, Komfortsignatur, Clientsystem) stay German in all comments
- The license check of runtime dependencies also covers the LIANA application (Docker and native image) and runs on every build; BSD-2-Clause and MIT-0 added to the allowlist
- Tests depending on the non-public KMS client are no longer published
- CONTRIBUTING.md describes the formatting check

## Release 0.7.7 (2026-10-23)

### changed

- Java sources formatted with Google Java Format (Spotless); the build checks the formatting, `./mvnw spotless:apply` fixes it
- Unused imports removed

## Release 0.7.6 (2026-10-23)

### changed

- Code comments and Javadoc in English (Java, JavaScript, Python, shell scripts and Dockerfiles); literal quotes from German specifications and test suites stay German

## Release 0.7.5 (2026-10-23)

### added

- Test coverage with JaCoCo for unit and integration tests of all modules, aggregated report in `liana-coverage/target/site/jacoco-aggregate`
- SonarQube analysis in the CI pipeline, fed with the aggregated coverage report

## Release 0.7.4 (2026-10-23)

### security

- Health professional card (HBA) images `hba-valid` and `g20/hba-g20` replaced by newly issued test cards whose certificates are revoked in the OCSP of the TI reference environment, so publishing their private keys grants nothing

## Release 0.7.3 (2026-10-23)

### added

- LIANA, a simulator for the parts of the TI connector (Konnektor) needed by the TI 2.0 Testhub for PoPP, ZETA and VSDM2
- Connector services via HTTP and HTTPS: service directory (`connector.sds`), card, card terminal, event, certificate, signature, encryption and verification services, VSDM ReadVSD
- Card access through the card engine kartos, with simulated card terminals and eHealth card terminals via SICCT
- Event notification of client systems via CETP
- Control Center (web UI) and Admin API on the management port to insert and remove cards, inject faults, script PIN entries and manage the information model
- Management interfaces (KMS) for several connector vendor profiles
- Docker images (JVM and native)
- Java 17 client libraries `konnektor-client`, `liana-contract` and `liana-control-client`, plus a conformance suite to run against any connector
- LICENSE (Apache 2.0), SECURITY.md, CONTRIBUTING.md, CODE_OF_CONDUCT.md and this file for the publication on GitHub
- Apache 2.0 license header in every source file; the build fails on a missing header (`license.header.txt`)
- License texts of Preact (MIT) and htm (Apache 2.0) next to the bundled `preact-htm.js` of the Control Center
- License declaration in the parent POM, inherited by all modules
- License notices of the Rust crates linked into kartos (`tools/kartos/THIRD-PARTY-NOTICES.txt`), also in the Docker images under `/opt/liana/licenses/kartos/`
- OWASP Dependency Check as Maven profile `owasp`, fails on critical findings (CVSS 9 and above)

### changed

- README in English; the detailed German manual moved to `docs/handbuch.md`
- Test data recorded from or signed by connector vendor products moved to `support/vendor/`, including the trace `popp-kon-tu`; tests using it carry the JUnit tag `vendor-data` and are skipped when the folder is missing
- Docker build context described as allowlist
- `konnektor-client/CHANGELOG.md` removed; all changes are listed in this file
- Manual without instructions that need gematik-internal access (image registry, Maven repository, CI)
- Tests using `tiger-cats-extensions` moved to `liana-trace-tests/src/test-cats/java` and only run when that folder exists
- Card image `smcb-valid` is now the public SMC-B 80276883110000168650 from gematik/ti2.0-testhub (Praxis Münchhausen-Hohenfels), with PIN.SMC set to 123456
