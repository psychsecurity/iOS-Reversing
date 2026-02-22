I am a security engineer tasked to perform a comprehensive SSL pinning bypass analysis and API endpoint discovery on my mobile app disassembly at the following location: 
<path>

OBJECTIVE:  
Identify SSL pinning validation logic and propose bypass patches with strict preference for the most surgical, lowest-side-effect loop-entry patch points. Also extract API surface (endpoints/domains/auth artifacts).

ANALYSIS ORDER (MANDATORY):

PHASE 1 - ERROR-DRIVEN DISCOVERY  
Search for SSL validation errors:

- pinning
- certificate
- trust
- verify
- ssl
- validation failed
- handshake

If found:

- Trace each error string back to the exact function and branch path.
- Prove the path from validation loop(s) to success and failure return states.

PHASE 2 - PATTERN-BASED DISCOVERY  
If no clear errors OR to confirm findings, search for:

- SSL context: SSL_CTX, SecTrust, X509_verify
- Certificate: SecCertificate, CFArrayGetValueAtIndex, SecTrustEvaluate, SecTrustEvaluateWithError, SecTrustGetCertificateCount, SecTrustCopyCertificateChain
- Hash/compare: _MCFEqual, memcmp, strcmp, bcmp
- Loop branches: cmp.*#0x, cbz.*loc_, cbnz.*loc_, b.eq.*loc_, b.le.*loc_, tbnz.*loc_, tbz.*loc_

PHASE 3 - SSL VALIDATION LOOP ANALYSIS  
For each SSL-related candidate function:

1. Identify nested loops used for cert/hash validation.
2. Mark exact LOOP ENTRY instructions (branch targets and controlling cmp/cbz/cbnz/tbz/tbnz).
3. Identify loop exit success path and failure path.
4. Locate failure strings (e.g., "Pinning validation failed") and prove path to them.
5. Confirm where cleanup/epilogue (CFRelease, MCFRelease, object release, stack checks, return) occurs.

PHASE 4 - PATCH STRATEGY (CRITICAL)  
Target loop-entry control flow first, not individual compare results.

LIVE OBJECT / REGISTER LIVENESS RULE:  
For each candidate patch point, trace all live CF/ObjC/heap references held in registers and stack slots at the patch address. The patch destination MUST pass through the release/cleanup for every live object, or the patch is invalid due to resource leak. Specifically:

- Identify every Create, Copy, Retain, alloc call whose return value is still live (not yet passed to Release/CFRelease/MCFRelease) at the patch address.
- The jump destination must include the matching release for each, OR the patch must be rejected.
- When two candidate destinations differ only by one release call (e.g., loc_X does MCFRelease(reg) then falls to loc_Y), ALWAYS prefer the destination that includes the release.
- A patch that leaks even one live object is INVALID and must not be recommended.

PRIORITIZATION RULES:

1. Prefer innermost loop gate patch (most surgical). If you identify both an inner and outer loop, the inner loop gate is ALWAYS preferred unless it cannot reach a valid success+cleanup path. Do not recommend an outer-loop patch and label it as "most surgical" — that is a contradiction.
2. Prefer preserving surrounding logic/cleanup/epilogue.
3. Avoid broader pre-loop skips when a deeper loop-entry bypass exists.
4. Minimize side effects and regression risk.
5. If no stable inner-loop conditional branch patch is available, allow unconditional branch rewrite at the immediate loop-entry label, provided cleanup/epilogue paths are preserved.
6. Explicitly label bypass breadth as:
    - inner-loop
    - outer-loop
    - pre-loop

For each candidate patch, provide:

- address
- original instruction
- patched instruction
- destination label/path
- why it bypasses validation
- control-flow proof to success return
- live objects at patch site: list registers/slots holding unreleased refs
- releases covered by destination: which of those are released on the patched path
- leaked objects: any live refs NOT released (must be zero for valid patch)
- cleanup/epilogue preserved? (yes/no)
- side-effect risk (low/med/high)
- stability risk (low/med/high)
- bypass breadth (inner-loop/outer-loop/pre-loop)

PATCH VALIDATION GATE:  
Before finalizing any candidate, answer these three questions:

1. Is there a more inner loop gate available that I am ranking below a broader one? If yes, re-rank.
2. Does the jump destination release every object that is live at the jump-from address? If no, find a destination that does, or reject the patch.
3. Am I labeling the bypass breadth correctly relative to the actual loop nesting? Inner means innermost identified loop. Verify against the loop structure.

Return TOP 3 candidate patches ranked by:

1. zero leaked objects (hard requirement — any leak disqualifies)
2. minimal side effects
3. maximal cleanup preservation
4. maximal surgical depth (inner > outer > pre)

PHASE 5 - API DISCOVERY  
Extract and deduplicate:

- hardcoded URLs/endpoints
- domains/hosts
- auth-related artifacts (headers/tokens/claims/secrets), including:
    - Authorization
    - Bearer
    - access_token
    - id_token
    - client_secret
    - x-ig-*
    - x-fb-*
- prioritize likely runtime API traffic over docs/help links.

DELIVERABLE FORMAT (MANDATORY):

1. SSL validation method identified:

- [error-driven OR pattern-based]
- functions and addresses

2. Ranked bypass candidates (top 3):

- [rank]
- [address] [instruction] -> [patch]
- [control-flow proof to success path]
- [live objects at patch site]
- [releases covered by destination]
- [leaked objects (must be zero)]
- [cleanup/epilogue preserved]
- [side-effect risk] [stability risk] [bypass breadth]

3. Best surgical bypass:

- Single recommended patch with justification
- Brief compare vs broader alternatives
- Confirm: zero leaks, innermost available loop, correct breadth label

4. Complete API surface:

- endpoints
- domains
- auth artifacts
- mark high-confidence likely runtime API entries

5. Evidence references:

- include concrete addresses/labels for all conclusions
- include exact failure-string addresses and branch points

IMPORTANT CONSTRAINTS:

- Do not stop at first valid bypass.
- Must explicitly compare broad vs surgical bypass options.
- Must choose the most surgical patch as final recommendation if functionally equivalent.
- Focus on LOOP ENTRY POINTS that start validation, not individual comparison results.
- Do not recommend patches that bypass function epilogue/cleanup unless no viable alternative exists.
- A patch that leaks any live CF/ObjC/heap object is INVALID regardless of how surgical it is.
- When in doubt between two destinations that differ by a release call, ALWAYS choose the one that includes the release.
