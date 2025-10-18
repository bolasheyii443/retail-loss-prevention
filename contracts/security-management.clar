;; Retail Loss Prevention Security Management Contract
;; Coordinates surveillance, incident tracking, investigations, and training

;; Error codes
(define-constant ERR-NOT-AUTHORIZED (err u100))
(define-constant ERR-INCIDENT-NOT-FOUND (err u101))
(define-constant ERR-INVESTIGATION-NOT-FOUND (err u102))
(define-constant ERR-INVALID-STATUS (err u103))
(define-constant ERR-INVALID-PRIORITY (err u104))
(define-constant ERR-TRAINING-NOT-FOUND (err u105))
(define-constant ERR-ALREADY-COMPLETED (err u106))

;; Contract owner
(define-constant CONTRACT-OWNER tx-sender)

;; Incident types
(define-constant TYPE-THEFT u1)
(define-constant TYPE-SHOPLIFTING u2)
(define-constant TYPE-VANDALISM u3)
(define-constant TYPE-FRAUD u4)
(define-constant TYPE-SUSPICIOUS u5)

;; Status constants
(define-constant STATUS-OPEN u1)
(define-constant STATUS-INVESTIGATING u2)
(define-constant STATUS-RESOLVED u3)
(define-constant STATUS-CLOSED u4)

;; Priority levels
(define-constant PRIORITY-LOW u1)
(define-constant PRIORITY-MEDIUM u2)
(define-constant PRIORITY-HIGH u3)
(define-constant PRIORITY-CRITICAL u4)

;; Training status
(define-constant TRAINING-SCHEDULED u1)
(define-constant TRAINING-COMPLETED u2)
(define-constant TRAINING-MISSED u3)

;; Data variables
(define-data-var incident-counter uint u0)
(define-data-var investigation-counter uint u0)
(define-data-var training-counter uint u0)

;; Security incidents map
(define-map incidents
  { incident-id: uint }
  {
    store-location: (string-ascii 100),
    incident-type: uint,
    description: (string-ascii 300),
    reported-by: principal,
    occurred-at: uint,
    reported-at: uint,
    priority: uint,
    status: uint,
    estimated-loss: uint,
    assigned-officer: (optional principal),
    resolution-notes: (string-ascii 200)
  }
)

;; Investigation cases map
(define-map investigations
  { investigation-id: uint }
  {
    incident-id: uint,
    lead-investigator: principal,
    case-notes: (string-ascii 500),
    evidence-count: uint,
    started-at: uint,
    completed-at: (optional uint),
    status: uint,
    outcome: (string-ascii 200)
  }
)

;; Surveillance coordination map
(define-map surveillance-logs
  { log-id: uint }
  {
    camera-id: (string-ascii 50),
    store-location: (string-ascii 100),
    operator: principal,
    start-time: uint,
    end-time: uint,
    incident-detected: bool,
    notes: (string-ascii 200)
  }
)

;; Training records map
(define-map training-records
  { training-id: uint }
  {
    employee: principal,
    training-type: (string-ascii 100),
    scheduled-date: uint,
    completion-date: (optional uint),
    trainer: principal,
    status: uint,
    score: (optional uint),
    certification-valid: bool
  }
)

;; Store security metrics map
(define-map store-metrics
  { store-id: (string-ascii 50) }
  {
    total-incidents: uint,
    resolved-incidents: uint,
    total-loss: uint,
    last-incident: uint,
    security-rating: uint,
    active-investigations: uint
  }
)

;; Report security incident
(define-public (report-incident (store-location (string-ascii 100)) (incident-type uint) (description (string-ascii 300)) (priority uint) (estimated-loss uint))
  (let
    (
      (incident-id (+ (var-get incident-counter) u1))
    )
    (asserts! (and (>= incident-type u1) (<= incident-type u5)) ERR-INVALID-STATUS)
    (asserts! (and (>= priority u1) (<= priority u4)) ERR-INVALID-PRIORITY)
    (asserts! (> (len description) u0) ERR-INVALID-STATUS)
    
    (map-set incidents
      { incident-id: incident-id }
      {
        store-location: store-location,
        incident-type: incident-type,
        description: description,
        reported-by: tx-sender,
        occurred-at: stacks-block-height,
        reported-at: stacks-block-height,
        priority: priority,
        status: STATUS-OPEN,
        estimated-loss: estimated-loss,
        assigned-officer: none,
        resolution-notes: ""
      }
    )
    
    ;; Update store metrics
    (let
      (
        (store-id (unwrap-panic (as-max-len? store-location u50)))
        (current-metrics (default-to
          {
            total-incidents: u0,
            resolved-incidents: u0,
            total-loss: u0,
            last-incident: u0,
            security-rating: u50,
            active-investigations: u0
          }
          (map-get? store-metrics { store-id: store-id })
        ))
      )
      (map-set store-metrics
        { store-id: store-id }
        (merge current-metrics {
          total-incidents: (+ (get total-incidents current-metrics) u1),
          total-loss: (+ (get total-loss current-metrics) estimated-loss),
          last-incident: stacks-block-height
        })
      )
    )
    
    (var-set incident-counter incident-id)
    (ok incident-id)
  )
)

;; Assign incident to security officer
(define-public (assign-incident (incident-id uint) (officer principal))
  (let
    (
      (incident (unwrap! (map-get? incidents { incident-id: incident-id }) ERR-INCIDENT-NOT-FOUND))
    )
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
    (asserts! (is-eq (get status incident) STATUS-OPEN) ERR-INVALID-STATUS)
    
    (map-set incidents
      { incident-id: incident-id }
      (merge incident {
        assigned-officer: (some officer),
        status: STATUS-INVESTIGATING
      })
    )
    
    (ok true)
  )
)

;; Start investigation
(define-public (start-investigation (incident-id uint) (initial-notes (string-ascii 500)))
  (let
    (
      (investigation-id (+ (var-get investigation-counter) u1))
      (incident (unwrap! (map-get? incidents { incident-id: incident-id }) ERR-INCIDENT-NOT-FOUND))
    )
    (asserts! (is-some (get assigned-officer incident)) ERR-NOT-AUTHORIZED)
    (asserts! (is-eq tx-sender (unwrap-panic (get assigned-officer incident))) ERR-NOT-AUTHORIZED)
    (asserts! (is-eq (get status incident) STATUS-INVESTIGATING) ERR-INVALID-STATUS)
    
    (map-set investigations
      { investigation-id: investigation-id }
      {
        incident-id: incident-id,
        lead-investigator: tx-sender,
        case-notes: initial-notes,
        evidence-count: u0,
        started-at: stacks-block-height,
        completed-at: none,
        status: STATUS-INVESTIGATING,
        outcome: ""
      }
    )
    
    (var-set investigation-counter investigation-id)
    (ok investigation-id)
  )
)

;; Update investigation progress
(define-public (update-investigation (investigation-id uint) (additional-notes (string-ascii 500)) (evidence-count uint))
  (let
    (
      (investigation (unwrap! (map-get? investigations { investigation-id: investigation-id }) ERR-INVESTIGATION-NOT-FOUND))
    )
    (asserts! (is-eq tx-sender (get lead-investigator investigation)) ERR-NOT-AUTHORIZED)
    (asserts! (is-eq (get status investigation) STATUS-INVESTIGATING) ERR-INVALID-STATUS)
    
    (map-set investigations
      { investigation-id: investigation-id }
      (merge investigation {
        case-notes: additional-notes,
        evidence-count: evidence-count
      })
    )
    
    (ok true)
  )
)

;; Close investigation
(define-public (close-investigation (investigation-id uint) (outcome (string-ascii 200)))
  (let
    (
      (investigation (unwrap! (map-get? investigations { investigation-id: investigation-id }) ERR-INVESTIGATION-NOT-FOUND))
      (incident (unwrap! (map-get? incidents { incident-id: (get incident-id investigation) }) ERR-INCIDENT-NOT-FOUND))
    )
    (asserts! (is-eq tx-sender (get lead-investigator investigation)) ERR-NOT-AUTHORIZED)
    (asserts! (is-eq (get status investigation) STATUS-INVESTIGATING) ERR-INVALID-STATUS)
    
    ;; Close investigation
    (map-set investigations
      { investigation-id: investigation-id }
      (merge investigation {
        completed-at: (some stacks-block-height),
        status: STATUS-RESOLVED,
        outcome: outcome
      })
    )
    
    ;; Close incident
    (map-set incidents
      { incident-id: (get incident-id investigation) }
      (merge incident {
        status: STATUS-CLOSED,
        resolution-notes: outcome
      })
    )
    
    ;; Update store metrics
    (let
      (
        (store-id (unwrap-panic (as-max-len? (get store-location incident) u50)))
        (current-metrics (unwrap! (map-get? store-metrics { store-id: store-id }) ERR-INVALID-STATUS))
      )
      (map-set store-metrics
        { store-id: store-id }
        (merge current-metrics {
          resolved-incidents: (+ (get resolved-incidents current-metrics) u1)
        })
      )
    )
    
    (ok true)
  )
)

;; Schedule training
(define-public (schedule-training (employee principal) (training-type (string-ascii 100)) (scheduled-date uint) (trainer principal))
  (let
    (
      (training-id (+ (var-get training-counter) u1))
    )
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
    (asserts! (> scheduled-date stacks-block-height) ERR-INVALID-STATUS)
    (asserts! (> (len training-type) u0) ERR-INVALID-STATUS)
    
    (map-set training-records
      { training-id: training-id }
      {
        employee: employee,
        training-type: training-type,
        scheduled-date: scheduled-date,
        completion-date: none,
        trainer: trainer,
        status: TRAINING-SCHEDULED,
        score: none,
        certification-valid: false
      }
    )
    
    (var-set training-counter training-id)
    (ok training-id)
  )
)

;; Complete training
(define-public (complete-training (training-id uint) (score uint))
  (let
    (
      (training (unwrap! (map-get? training-records { training-id: training-id }) ERR-TRAINING-NOT-FOUND))
    )
    (asserts! (or (is-eq tx-sender (get trainer training)) (is-eq tx-sender CONTRACT-OWNER)) ERR-NOT-AUTHORIZED)
    (asserts! (is-eq (get status training) TRAINING-SCHEDULED) ERR-INVALID-STATUS)
    (asserts! (<= score u100) ERR-INVALID-STATUS)
    
    (map-set training-records
      { training-id: training-id }
      (merge training {
        completion-date: (some stacks-block-height),
        status: TRAINING-COMPLETED,
        score: (some score),
        certification-valid: (>= score u70)
      })
    )
    
    (ok (>= score u70))
  )
)

;; Log surveillance activity
(define-public (log-surveillance (camera-id (string-ascii 50)) (store-location (string-ascii 100)) (start-time uint) (end-time uint) (incident-detected bool) (notes (string-ascii 200)))
  (let
    (
      (log-id (+ (var-get incident-counter) u1))
    )
    (asserts! (> end-time start-time) ERR-INVALID-STATUS)
    (asserts! (> (len camera-id) u0) ERR-INVALID-STATUS)
    
    (map-set surveillance-logs
      { log-id: log-id }
      {
        camera-id: camera-id,
        store-location: store-location,
        operator: tx-sender,
        start-time: start-time,
        end-time: end-time,
        incident-detected: incident-detected,
        notes: notes
      }
    )
    
    (ok log-id)
  )
)

;; Get incident details
(define-read-only (get-incident (incident-id uint))
  (map-get? incidents { incident-id: incident-id })
)

;; Get investigation details
(define-read-only (get-investigation (investigation-id uint))
  (map-get? investigations { investigation-id: investigation-id })
)

;; Get training record
(define-read-only (get-training-record (training-id uint))
  (map-get? training-records { training-id: training-id })
)

;; Get store metrics
(define-read-only (get-store-metrics (store-id (string-ascii 50)))
  (map-get? store-metrics { store-id: store-id })
)

;; Get surveillance log
(define-read-only (get-surveillance-log (log-id uint))
  (map-get? surveillance-logs { log-id: log-id })
)

;; Get incident count
(define-read-only (get-incident-count)
  (var-get incident-counter)
)

;; Get investigation count
(define-read-only (get-investigation-count)
  (var-get investigation-counter)
)

;; Get training count
(define-read-only (get-training-count)
  (var-get training-counter)
)
