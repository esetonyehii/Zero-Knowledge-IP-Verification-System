;; Zero-Knowledge IP Verification System
;; A decentralized system for verifying intellectual property ownership without revealing the actual IP content

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-found (err u101))
(define-constant err-already-exists (err u102))
(define-constant err-unauthorized (err u103))
(define-constant err-invalid-proof (err u104))
(define-constant err-expired (err u105))
(define-constant err-invalid-status (err u106))
(define-constant err-insufficient-stake (err u107))

;; Verification status types
(define-constant status-pending u0)
(define-constant status-verified u1)
(define-constant status-challenged u2)
(define-constant status-revoked u3)

;; Stake requirements (in microSTX)
(define-constant min-stake u1000000) ;; 1 STX minimum stake

;; Data Variables
(define-data-var next-ip-id uint u1)
(define-data-var next-verification-id uint u1)
(define-data-var protocol-fee uint u10000) ;; 0.01 STX
(define-data-var challenge-period uint u1000) ;; Challenge period in units

;; Data Maps

;; IP Registry - stores commitment hashes and metadata
(define-map ip-registry
    uint ;; ip-id
    {
        owner: principal,
        commitment-hash: (buff 32), ;; Hash of IP content + salt
        metadata-uri: (string-ascii 256), ;; IPFS or other storage URI
        timestamp: uint,
        status: uint,
        stake-amount: uint,
        verifier-count: uint
    }
)

;; Zero-Knowledge Proofs - stores proof data without revealing IP
(define-map zk-proofs
    uint ;; verification-id
    {
        ip-id: uint,
        verifier: principal,
        proof-hash: (buff 32), ;; Hash of the ZK proof
        verification-type: (string-ascii 64),
        timestamp: uint,
        is-valid: bool
    }
)

;; Verifier Registry - trusted verifiers who can validate proofs
(define-map verifiers
    principal
    {
        reputation-score: uint,
        total-verifications: uint,
        successful-verifications: uint,
        is-active: bool,
        registration-time: uint
    }
)

;; Challenge Registry - for disputed IPs
(define-map challenges
    uint ;; ip-id
    {
        challenger: principal,
        challenge-hash: (buff 32),
        stake-amount: uint,
        timestamp: uint,
        resolved: bool,
        challenger-won: bool
    }
)

;; Access Control - who can view/verify specific IP
(define-map access-grants
    {ip-id: uint, grantee: principal}
    {
        can-verify: bool,
        can-challenge: bool,
        granted-at: uint,
        expires-at: uint
    }
)

;; Ownership tracking
(define-map owner-ips
    {owner: principal, index: uint}
    uint ;; ip-id
)

(define-map owner-ip-count
    principal
    uint
)

;; Read-only functions

(define-read-only (get-ip-details (ip-id uint))
    (map-get? ip-registry ip-id)
)

(define-read-only (get-verification (verification-id uint))
    (map-get? zk-proofs verification-id)
)

(define-read-only (get-verifier-info (verifier principal))
    (map-get? verifiers verifier)
)

(define-read-only (get-challenge (ip-id uint))
    (map-get? challenges ip-id)
)

(define-read-only (has-access (ip-id uint) (grantee principal))
    (match (map-get? access-grants {ip-id: ip-id, grantee: grantee})
        access (and (get can-verify access) 
                    (> (get expires-at access) stx-liquid-supply))
        false
    )
)

(define-read-only (get-owner-ip-count (owner principal))
    (default-to u0 (map-get? owner-ip-count owner))
)

(define-read-only (get-owner-ip-by-index (owner principal) (index uint))
    (map-get? owner-ips {owner: owner, index: index})
)

(define-read-only (get-protocol-fee)
    (var-get protocol-fee)
)

(define-read-only (is-verifier-active (verifier principal))
    (match (map-get? verifiers verifier)
        verifier-data (get is-active verifier-data)
        false
    )
)

;; Private functions

(define-private (increment-ip-id)
    (let ((current-id (var-get next-ip-id)))
        (var-set next-ip-id (+ current-id u1))
        current-id
    )
)

(define-private (increment-verification-id)
    (let ((current-id (var-get next-verification-id)))
        (var-set next-verification-id (+ current-id u1))
        current-id
    )
)

(define-private (add-ip-to-owner (owner principal) (ip-id uint))
    (begin
        (map-set owner-ips 
            {owner: owner, index: (get-owner-ip-count owner)} 
            ip-id)
        (map-set owner-ip-count 
            owner 
            (+ (get-owner-ip-count owner) u1))
        true
    )
)

;; Public functions

;; Register new IP with commitment hash
(define-public (register-ip 
    (commitment-hash (buff 32))
    (metadata-uri (string-ascii 256))
    (stake-amount uint))
    (let
        (
            (ip-id (increment-ip-id))
            (current-supply stx-liquid-supply)
        )
        ;; Validate stake amount
        (asserts! (>= stake-amount min-stake) err-insufficient-stake)
        
        ;; Transfer stake
        (try! (stx-transfer? stake-amount tx-sender (as-contract tx-sender)))
        
        ;; Register IP
        (map-set ip-registry ip-id {
            owner: tx-sender,
            commitment-hash: commitment-hash,
            metadata-uri: metadata-uri,
            timestamp: current-supply,
            status: status-pending,
            stake-amount: stake-amount,
            verifier-count: u0
        })
        
        ;; Add to owner tracking
        (add-ip-to-owner tx-sender ip-id)
        
        (ok ip-id)
    )
)

;; Register as a verifier
(define-public (register-verifier)
    (let ((current-supply stx-liquid-supply))
        (asserts! (is-none (map-get? verifiers tx-sender)) err-already-exists)
        
        (map-set verifiers tx-sender {
            reputation-score: u100,
            total-verifications: u0,
            successful-verifications: u0,
            is-active: true,
            registration-time: current-supply
        })
        
        (ok true)
    )
)

;; Submit zero-knowledge proof for verification
(define-public (submit-zk-proof
    (ip-id uint)
    (proof-hash (buff 32))
    (verification-type (string-ascii 64)))
    (let
        (
            (verification-id (increment-verification-id))
            (ip-data (unwrap! (map-get? ip-registry ip-id) err-not-found))
            (verifier-data (unwrap! (map-get? verifiers tx-sender) err-unauthorized))
            (current-supply stx-liquid-supply)
        )
        ;; Verify verifier is active
        (asserts! (get is-active verifier-data) err-unauthorized)
        
        ;; Check access rights or if verifier has general access
        (asserts! 
            (or 
                (is-eq tx-sender (get owner ip-data))
                (has-access ip-id tx-sender)
            )
            err-unauthorized
        )
        
        ;; Store proof
        (map-set zk-proofs verification-id {
            ip-id: ip-id,
            verifier: tx-sender,
            proof-hash: proof-hash,
            verification-type: verification-type,
            timestamp: current-supply,
            is-valid: true
        })
        
        ;; Update IP verification count
        (map-set ip-registry ip-id 
            (merge ip-data {verifier-count: (+ (get verifier-count ip-data) u1)})
        )
        
        ;; Update verifier stats
        (map-set verifiers tx-sender
            (merge verifier-data {
                total-verifications: (+ (get total-verifications verifier-data) u1),
                successful-verifications: (+ (get successful-verifications verifier-data) u1)
            })
        )
        
        (ok verification-id)
    )
)

;; Verify IP ownership (by owner or authorized party)
(define-public (verify-ip (ip-id uint))
    (let
        (
            (ip-data (unwrap! (map-get? ip-registry ip-id) err-not-found))
        )
        ;; Only owner or verifier can verify
        (asserts! 
            (or 
                (is-eq tx-sender (get owner ip-data))
                (is-verifier-active tx-sender)
            )
            err-unauthorized
        )
        
        ;; Check if IP has enough verifications (at least 1)
        (asserts! (> (get verifier-count ip-data) u0) err-invalid-proof)
        
        ;; Update status to verified
        (map-set ip-registry ip-id 
            (merge ip-data {status: status-verified})
        )
        
        (ok true)
    )
)

;; Grant access to another party for verification
(define-public (grant-access
    (ip-id uint)
    (grantee principal)
    (can-verify bool)
    (can-challenge bool)
    (duration uint))
    (let
        (
            (ip-data (unwrap! (map-get? ip-registry ip-id) err-not-found))
            (current-supply stx-liquid-supply)
        )
        ;; Only owner can grant access
        (asserts! (is-eq tx-sender (get owner ip-data)) err-unauthorized)
        
        ;; Grant access
        (map-set access-grants
            {ip-id: ip-id, grantee: grantee}
            {
                can-verify: can-verify,
                can-challenge: can-challenge,
                granted-at: current-supply,
                expires-at: (+ current-supply duration)
            }
        )
        
        (ok true)
    )
)

;; Challenge an IP registration
(define-public (challenge-ip
    (ip-id uint)
    (challenge-hash (buff 32))
    (stake-amount uint))
    (let
        (
            (ip-data (unwrap! (map-get? ip-registry ip-id) err-not-found))
            (current-supply stx-liquid-supply)
        )
        ;; Cannot challenge own IP
        (asserts! (not (is-eq tx-sender (get owner ip-data))) err-unauthorized)
        
        ;; Check if already challenged
        (asserts! (is-none (map-get? challenges ip-id)) err-already-exists)
        
        ;; Require minimum stake
        (asserts! (>= stake-amount min-stake) err-insufficient-stake)
        
        ;; Transfer challenge stake
        (try! (stx-transfer? stake-amount tx-sender (as-contract tx-sender)))
        
        ;; Register challenge
        (map-set challenges ip-id {
            challenger: tx-sender,
            challenge-hash: challenge-hash,
            stake-amount: stake-amount,
            timestamp: current-supply,
            resolved: false,
            challenger-won: false
        })
        
        ;; Update IP status
        (map-set ip-registry ip-id 
            (merge ip-data {status: status-challenged})
        )
        
        (ok true)
    )
)

;; Resolve a challenge (by contract owner or arbitrator)
(define-public (resolve-challenge
    (ip-id uint)
    (challenger-won bool))
    (let
        (
            (ip-data (unwrap! (map-get? ip-registry ip-id) err-not-found))
            (challenge-data (unwrap! (map-get? challenges ip-id) err-not-found))
        )
        ;; Only contract owner can resolve (in production, use arbitrator logic)
        (asserts! (is-eq tx-sender contract-owner) err-owner-only)
        
        ;; Check if already resolved
        (asserts! (not (get resolved challenge-data)) err-invalid-status)
        
        ;; Update challenge
        (map-set challenges ip-id
            (merge challenge-data {
                resolved: true,
                challenger-won: challenger-won
            })
        )
        
        ;; Handle stakes based on outcome
        (if challenger-won
            (begin
                ;; Challenger wins: return challenger stake + IP owner stake
                (try! (as-contract (stx-transfer? 
                    (+ (get stake-amount challenge-data) (get stake-amount ip-data))
                    tx-sender
                    (get challenger challenge-data)
                )))
                ;; Revoke IP
                (map-set ip-registry ip-id (merge ip-data {status: status-revoked}))
            )
            (begin
                ;; Owner wins: return owner stake + challenger stake
                (try! (as-contract (stx-transfer?
                    (+ (get stake-amount challenge-data) (get stake-amount ip-data))
                    tx-sender
                    (get owner ip-data)
                )))
                ;; Restore verified status
                (map-set ip-registry ip-id (merge ip-data {status: status-verified}))
            )
        )
        
        (ok true)
    )
)

;; Revoke access
(define-public (revoke-access (ip-id uint) (grantee principal))
    (let
        (
            (ip-data (unwrap! (map-get? ip-registry ip-id) err-not-found))
        )
        ;; Only owner can revoke
        (asserts! (is-eq tx-sender (get owner ip-data)) err-unauthorized)
        
        (ok (map-delete access-grants {ip-id: ip-id, grantee: grantee}))
    )
)

;; Deactivate verifier (self or owner)
(define-public (deactivate-verifier (verifier principal))
    (let
        (
            (verifier-data (unwrap! (map-get? verifiers verifier) err-not-found))
        )
        ;; Only verifier themselves or contract owner
        (asserts! 
            (or (is-eq tx-sender verifier) (is-eq tx-sender contract-owner))
            err-unauthorized
        )
        
        (map-set verifiers verifier
            (merge verifier-data {is-active: false})
        )
        
        (ok true)
    )
)

;; Admin function to update protocol fee
(define-public (set-protocol-fee (new-fee uint))
    (begin
        (asserts! (is-eq tx-sender contract-owner) err-owner-only)
        (var-set protocol-fee new-fee)
        (ok true)
    )
)

;; Admin function to update challenge period
(define-public (set-challenge-period (new-period uint))
    (begin
        (asserts! (is-eq tx-sender contract-owner) err-owner-only)
        (var-set challenge-period new-period)
        (ok true)
    )
)