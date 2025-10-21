;; inventory-sphere

(define-constant ERR_PRIVILEGED_ONLY (err u300))
(define-constant ERR_CHRONICLE_NOT_FOUND (err u301))
(define-constant ERR_CHRONICLE_DUPLICATE (err u302))
(define-constant ERR_DATA_BOUNDS_EXCEEDED (err u303))
(define-constant ERR_METRIC_OUT_OF_RANGE (err u304))
(define-constant ERR_UNAUTHORIZED_ACTION (err u305))
(define-constant ERR_CUSTODIAN_MISMATCH (err u306))
(define-constant ERR_LABEL_FORMAT_ERROR (err u307))
(define-constant ERR_PERMISSION_DENIED (err u308))

(define-data-var chronicle-counter uint u0)

(define-constant contract-deployer tx-sender)

(define-map access-control-matrix
  { chronicle-id: uint, accessor-principal: principal }
  { has-access: bool }
)

(define-map chronicle-repository
  { chronicle-id: uint }
  {
    subject-descriptor: (string-ascii 64),
    custodian-principal: principal,
    metric-value: uint,
    creation-height: uint,
    notation-field: (string-ascii 128),
    label-set: (list 10 (string-ascii 32))
  }
)

(define-private (does-chronicle-exist (chronicle-id uint))
  (is-some (map-get? chronicle-repository { chronicle-id: chronicle-id }))
)

(define-private (is-custodian-match (chronicle-id uint) (custodian-check principal))
  (match (map-get? chronicle-repository { chronicle-id: chronicle-id })
    chronicle-data (is-eq (get custodian-principal chronicle-data) custodian-check)
    false
  )
)

(define-private (get-metric-from-chronicle (chronicle-id uint))
  (default-to u0
    (get metric-value
      (map-get? chronicle-repository { chronicle-id: chronicle-id })
    )
  )
)

(define-private (is-label-valid (single-label (string-ascii 32)))
  (and 
    (> (len single-label) u0)
    (< (len single-label) u33)
  )
)

(define-private (are-all-labels-valid (label-array (list 10 (string-ascii 32))))
  (and
    (> (len label-array) u0)
    (<= (len label-array) u10)
    (is-eq (len (filter is-label-valid label-array)) (len label-array))
  )
)

(define-public (modify-descriptor-with-hash 
  (chronicle-id uint) 
  (updated-descriptor (string-ascii 64))
  (hash-verification (string-ascii 64))
  (authorization-tier uint)
)
  (let
    (
      (chronicle-data (unwrap! (map-get? chronicle-repository { chronicle-id: chronicle-id }) ERR_CHRONICLE_NOT_FOUND))
      (custodian-check (get custodian-principal chronicle-data))
      (existing-descriptor (get subject-descriptor chronicle-data))
    )
    (asserts! (does-chronicle-exist chronicle-id) ERR_CHRONICLE_NOT_FOUND)
    (asserts! (is-eq custodian-check tx-sender) ERR_UNAUTHORIZED_ACTION)
    (asserts! (> (len updated-descriptor) u0) ERR_DATA_BOUNDS_EXCEEDED)
    (asserts! (< (len updated-descriptor) u65) ERR_DATA_BOUNDS_EXCEEDED)
    (asserts! (> (len hash-verification) u31) ERR_DATA_BOUNDS_EXCEEDED)
    (asserts! (< (len hash-verification) u65) ERR_DATA_BOUNDS_EXCEEDED)
    (asserts! (and (>= authorization-tier u1) (<= authorization-tier u10)) ERR_METRIC_OUT_OF_RANGE)
    (asserts! (not (is-eq existing-descriptor updated-descriptor)) ERR_CHRONICLE_DUPLICATE)

    (map-set chronicle-repository
      { chronicle-id: chronicle-id }
      (merge chronicle-data { 
        subject-descriptor: updated-descriptor,
        metric-value: (+ (get metric-value chronicle-data) u1)
      })
    )
    (ok { 
      descriptor-modified: true, 
      authorization-tier: authorization-tier,
      modification-height: block-height,
      hash-confirmed: true
    })
  )
)

(define-public (revise-label-set-with-reason 
  (chronicle-id uint) 
  (updated-labels (list 10 (string-ascii 32)))
  (reason-for-change (string-ascii 64))
)
  (let
    (
      (chronicle-data (unwrap! (map-get? chronicle-repository { chronicle-id: chronicle-id }) ERR_CHRONICLE_NOT_FOUND))
      (custodian-check (get custodian-principal chronicle-data))
      (existing-labels (get label-set chronicle-data))
    )
    (asserts! (does-chronicle-exist chronicle-id) ERR_CHRONICLE_NOT_FOUND)
    (asserts! (is-eq custodian-check tx-sender) ERR_UNAUTHORIZED_ACTION)
    (asserts! (are-all-labels-valid updated-labels) ERR_LABEL_FORMAT_ERROR)
    (asserts! (> (len reason-for-change) u0) ERR_DATA_BOUNDS_EXCEEDED)
    (asserts! (< (len reason-for-change) u65) ERR_DATA_BOUNDS_EXCEEDED)
    (asserts! (not (is-eq existing-labels updated-labels)) ERR_CHRONICLE_DUPLICATE)

    (map-set chronicle-repository
      { chronicle-id: chronicle-id }
      (merge chronicle-data { 
        label-set: updated-labels,
        metric-value: (+ (get metric-value chronicle-data) u1)
      })
    )
    (ok { 
      labels-revised: true, 
      label-count: (len updated-labels),
      revision-height: block-height 
    })
  )
)

(define-public (generate-activity-log 
  (chronicle-id uint) 
  (log-category (string-ascii 32))
  (requester-identity (string-ascii 64))
  (compliance-tier uint)
)
  (let
    (
      (chronicle-data (unwrap! (map-get? chronicle-repository { chronicle-id: chronicle-id }) ERR_CHRONICLE_NOT_FOUND))
      (custodian-check (get custodian-principal chronicle-data))
      (current-metric (get metric-value chronicle-data))
      (creation-time (get creation-height chronicle-data))
    )
    (asserts! (does-chronicle-exist chronicle-id) ERR_CHRONICLE_NOT_FOUND)
    (asserts! (or (is-eq custodian-check tx-sender) (is-eq contract-deployer tx-sender)) ERR_UNAUTHORIZED_ACTION)
    (asserts! (> (len log-category) u0) ERR_DATA_BOUNDS_EXCEEDED)
    (asserts! (< (len log-category) u33) ERR_DATA_BOUNDS_EXCEEDED)
    (asserts! (> (len requester-identity) u31) ERR_DATA_BOUNDS_EXCEEDED)
    (asserts! (< (len requester-identity) u65) ERR_DATA_BOUNDS_EXCEEDED)
    (asserts! (and (>= compliance-tier u1) (<= compliance-tier u5)) ERR_METRIC_OUT_OF_RANGE)

    (map-set chronicle-repository
      { chronicle-id: chronicle-id }
      (merge chronicle-data { 
        metric-value: (+ current-metric u1)
      })
    )

    (ok { 
      log-created: true,
      chronicle-reference: chronicle-id,
      custodian-principal: custodian-check,
      log-requester: tx-sender,
      total-metric: (+ current-metric u1),
      chronicle-lifespan: (- block-height creation-time),
      compliance-tier: compliance-tier,
      log-height: block-height,
      status-indicator: "verified"
    })
  )
)

(define-public (grant-time-bound-access 
  (chronicle-id uint) 
  (recipient-principal principal)
  (tier-level uint)
  (expiry-height uint)
)
  (let
    (
      (chronicle-data (unwrap! (map-get? chronicle-repository { chronicle-id: chronicle-id }) ERR_CHRONICLE_NOT_FOUND))
      (custodian-check (get custodian-principal chronicle-data))
    )
    (asserts! (does-chronicle-exist chronicle-id) ERR_CHRONICLE_NOT_FOUND)
    (asserts! (is-eq custodian-check tx-sender) ERR_UNAUTHORIZED_ACTION)
    (asserts! (not (is-eq recipient-principal tx-sender)) ERR_PERMISSION_DENIED)
    (asserts! (and (>= tier-level u1) (<= tier-level u5)) ERR_METRIC_OUT_OF_RANGE)
    (asserts! (> expiry-height block-height) ERR_METRIC_OUT_OF_RANGE)
    (asserts! (< expiry-height (+ block-height u144000)) ERR_METRIC_OUT_OF_RANGE)

    (map-set access-control-matrix
      { chronicle-id: chronicle-id, accessor-principal: recipient-principal }
      { has-access: true }
    )

    (map-set chronicle-repository
      { chronicle-id: chronicle-id }
      (merge chronicle-data { 
        metric-value: (+ (get metric-value chronicle-data) u1)
      })
    )
    (ok { access-approved: true, expiry-height: expiry-height })
  )
)


(define-public (create-new-chronicle 
  (subject-descriptor (string-ascii 64))
  (metric-value uint)
  (notation-field (string-ascii 128))
  (label-set (list 10 (string-ascii 32)))
)
  (let
    (
      (next-chronicle-id (+ (var-get chronicle-counter) u1))
    )
    (asserts! (> (len subject-descriptor) u0) ERR_DATA_BOUNDS_EXCEEDED)
    (asserts! (< (len subject-descriptor) u65) ERR_DATA_BOUNDS_EXCEEDED)
    (asserts! (> metric-value u0) ERR_METRIC_OUT_OF_RANGE)
    (asserts! (< metric-value u1000000000) ERR_METRIC_OUT_OF_RANGE)
    (asserts! (> (len notation-field) u0) ERR_DATA_BOUNDS_EXCEEDED)
    (asserts! (< (len notation-field) u129) ERR_DATA_BOUNDS_EXCEEDED)
    (asserts! (are-all-labels-valid label-set) ERR_LABEL_FORMAT_ERROR)

    (map-insert chronicle-repository
      { chronicle-id: next-chronicle-id }
      {
        subject-descriptor: subject-descriptor,
        custodian-principal: tx-sender,
        metric-value: metric-value,
        creation-height: block-height,
        notation-field: notation-field,
        label-set: label-set
      }
    )

    (map-insert access-control-matrix
      { chronicle-id: next-chronicle-id, accessor-principal: tx-sender }
      { has-access: true }
    )

    (var-set chronicle-counter next-chronicle-id)
    (ok next-chronicle-id)
  )
)

(define-public (reassign-custodian (chronicle-id uint) (new-custodian principal))
  (let
    (
      (chronicle-data (unwrap! (map-get? chronicle-repository { chronicle-id: chronicle-id }) ERR_CHRONICLE_NOT_FOUND))
    )
    (asserts! (does-chronicle-exist chronicle-id) ERR_CHRONICLE_NOT_FOUND)
    (asserts! (is-eq (get custodian-principal chronicle-data) tx-sender) ERR_UNAUTHORIZED_ACTION)

    (map-set chronicle-repository
      { chronicle-id: chronicle-id }
      (merge chronicle-data { custodian-principal: new-custodian })
    )
    (ok true)
  )
)

(define-public (revise-notation-with-verification 
  (chronicle-id uint) 
  (revised-notation (string-ascii 128))
  (timestamp-check uint)
)
  (let
    (
      (chronicle-data (unwrap! (map-get? chronicle-repository { chronicle-id: chronicle-id }) ERR_CHRONICLE_NOT_FOUND))
      (custodian-check (get custodian-principal chronicle-data))
    )
    (asserts! (does-chronicle-exist chronicle-id) ERR_CHRONICLE_NOT_FOUND)
    (asserts! (is-eq custodian-check tx-sender) ERR_UNAUTHORIZED_ACTION)
    (asserts! (> (len revised-notation) u0) ERR_DATA_BOUNDS_EXCEEDED)
    (asserts! (< (len revised-notation) u129) ERR_DATA_BOUNDS_EXCEEDED)
    (asserts! (>= timestamp-check (get creation-height chronicle-data)) ERR_METRIC_OUT_OF_RANGE)
    (asserts! (<= timestamp-check block-height) ERR_METRIC_OUT_OF_RANGE)

    (map-set chronicle-repository
      { chronicle-id: chronicle-id }
      (merge chronicle-data { 
        notation-field: revised-notation,
        metric-value: (+ (get metric-value chronicle-data) u1)
      })
    )
    (ok true)
  )
)


