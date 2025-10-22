;; con-chain-repository-

;; ========================================
;; CONSTANT ERROR CODES
;; ========================================
(define-constant ERR_ITEM_MISSING (err u401))
(define-constant ERR_ITEM_EXISTS (err u402))
(define-constant ERR_INVALID_STRING (err u403))
(define-constant ERR_VALUE_RANGE (err u404))
(define-constant ERR_UNAUTHORIZED (err u405))
(define-constant ERR_INVALID_PARAMS (err u406))
(define-constant ERR_FEATURE_OFF (err u407))
(define-constant ERR_FORBIDDEN (err u408))
(define-constant ERR_BAD_AUTH (err u409))
(define-constant ERR_BAD_PRINCIPAL (err u410))
(define-constant ERR_ALREADY_SAVED (err u411))
(define-constant ERR_LIST_EMPTY (err u412))

;; ========================================
;; DATA VARIABLES
;; ========================================
(define-constant CONTRACT_OWNER tx-sender)
(define-data-var item-counter uint u0)

;; ========================================
;; DATA MAP STRUCTURES
;; ========================================


(define-map saved-items-map
  { owner-principal: principal, item-id: uint }
  {
    saved-at: uint,
    updated-at: uint
  }
)

(define-map permission-registry
  { item-id: uint, allowed-principal: principal }
  { 
    is-allowed: bool,
    granted-by: principal,
    granted-at: uint
  }
)

(define-map stored-items
  { item-id: uint }
  {
    item-title: (string-ascii 64),
    owner-principal: principal,
    size-value: uint,
    created-height: uint,
    location-tag: (string-ascii 32),
    description-text: (string-ascii 128),
    labels: (list 10 (string-ascii 32))
  }
)

;; ========================================
;; READ-ONLY HELPER FUNCTIONS
;; ========================================

(define-private (check-permission (item-id uint) (caller principal))
  (match (map-get? permission-registry { item-id: item-id, allowed-principal: caller })
    perm-data (get is-allowed perm-data)
    false
  )
)

(define-private (in-saved-list (item-id uint) (caller principal))
  (is-some (map-get? saved-items-map { owner-principal: caller, item-id: item-id }))
)


(define-private (item-exists (item-id uint))
  (is-some (map-get? stored-items { item-id: item-id }))
)

(define-private (is-item-owner (item-id uint) (caller principal))
  (match (map-get? stored-items { item-id: item-id })
    item-data (is-eq (get owner-principal item-data) caller)
    false
  )
)

(define-private (valid-principal (addr principal))
  (not (is-eq addr 'ST000000000000000000002AMW42H))
)

(define-private (get-item-size (item-id uint))
  (default-to u0 
    (get size-value 
      (map-get? stored-items { item-id: item-id })
    )
  )
)

;; ========================================
;; LABEL VALIDATION FUNCTIONS
;; ========================================

(define-private (check-label (label (string-ascii 32)))
  (and 
    (> (len label) u0)
    (< (len label) u33)
  )
)

(define-private (check-all-labels (labels (list 10 (string-ascii 32))))
  (and
    (> (len labels) u0)
    (<= (len labels) u10)
    (is-eq (len (filter check-label labels)) (len labels))
  )
)


;; ========================================
;; PERMISSION MANAGEMENT
;; ========================================

(define-public (grant-access (item-id uint) (recipient principal))
  (let
    (
      (item-data (unwrap! (map-get? stored-items { item-id: item-id }) ERR_ITEM_MISSING))
    )
    (asserts! (item-exists item-id) ERR_ITEM_MISSING)
    (asserts! (is-item-owner item-id tx-sender) ERR_UNAUTHORIZED)
    (asserts! (not (is-eq recipient tx-sender)) ERR_BAD_AUTH)

    (map-set permission-registry
      { item-id: item-id, allowed-principal: recipient }
      { 
        is-allowed: true,
        granted-by: tx-sender,
        granted-at: block-height
      }
    )
    (ok true)
  )
)

(define-public (revoke-access (item-id uint) (recipient principal))
  (let
    (
      (item-data (unwrap! (map-get? stored-items { item-id: item-id }) ERR_ITEM_MISSING))
      (perm-data (unwrap! (map-get? permission-registry { item-id: item-id, allowed-principal: recipient }) ERR_UNAUTHORIZED))
    )
    (asserts! (item-exists item-id) ERR_ITEM_MISSING)
    (asserts! (is-item-owner item-id tx-sender) ERR_UNAUTHORIZED)
    (asserts! (not (is-eq recipient tx-sender)) ERR_BAD_AUTH)

    (map-delete permission-registry { item-id: item-id, allowed-principal: recipient })
    (if (in-saved-list item-id recipient)
      (map-delete saved-items-map { owner-principal: recipient, item-id: item-id })
      true
    )
    (ok true)
  )
)

(define-read-only (has-access (item-id uint) (caller principal))
  (ok (check-permission item-id caller))
)

;; ========================================
;; OWNERSHIP TRANSFER
;; ========================================

(define-public (change-owner (item-id uint) (new-owner principal))
  (let
    (
      (item-data (unwrap! (map-get? stored-items { item-id: item-id }) ERR_ITEM_MISSING))
    )
    (asserts! (item-exists item-id) ERR_ITEM_MISSING)
    (asserts! (is-item-owner item-id tx-sender) ERR_UNAUTHORIZED)
    (asserts! (not (is-eq new-owner tx-sender)) ERR_BAD_AUTH)
    (asserts! (valid-principal new-owner) ERR_BAD_PRINCIPAL)

    (map-set stored-items
      { item-id: item-id }
      (merge item-data { owner-principal: new-owner })
    )

    (map-set permission-registry
      { item-id: item-id, allowed-principal: new-owner }
      {
        is-allowed: true,
        granted-by: tx-sender,
        granted-at: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; PUBLIC WRITE FUNCTIONS
;; ========================================

(define-public (register-new-item (title (string-ascii 64)) (size uint) (location (string-ascii 32)) 
                                  (description (string-ascii 128)) (labels (list 10 (string-ascii 32))))
  (let
    (
      (new-id (+ (var-get item-counter) u1))
    )
    (asserts! (> (len title) u0) ERR_INVALID_STRING)
    (asserts! (< (len title) u65) ERR_INVALID_STRING)
    (asserts! (> size u0) ERR_VALUE_RANGE)
    (asserts! (< size u1000000000) ERR_VALUE_RANGE)
    (asserts! (> (len location) u0) ERR_INVALID_PARAMS)
    (asserts! (< (len location) u33) ERR_INVALID_PARAMS)
    (asserts! (> (len description) u0) ERR_INVALID_STRING)
    (asserts! (< (len description) u129) ERR_INVALID_STRING)
    (asserts! (check-all-labels labels) ERR_INVALID_STRING)

    (map-insert stored-items
      { item-id: new-id }
      {
        item-title: title,
        owner-principal: tx-sender,
        size-value: size,
        created-height: block-height,
        location-tag: location,
        description-text: description,
        labels: labels
      }
    )

    (map-insert permission-registry
      { item-id: new-id, allowed-principal: tx-sender }
      { 
        is-allowed: true,
        granted-by: tx-sender,
        granted-at: block-height
      }
    )
    (var-set item-counter new-id)
    (ok new-id)
  )
)

;; ========================================
;; SAVED LIST OPERATIONS
;; ========================================

(define-public (add-to-saved (item-id uint))
  (let
    (
      (item-data (unwrap! (map-get? stored-items { item-id: item-id }) ERR_ITEM_MISSING))
    )
    (asserts! (item-exists item-id) ERR_ITEM_MISSING)
    (asserts! (check-permission item-id tx-sender) ERR_FORBIDDEN)
    (asserts! (not (in-saved-list item-id tx-sender)) ERR_ALREADY_SAVED)

    (map-insert saved-items-map
      { owner-principal: tx-sender, item-id: item-id }
      {
        saved-at: block-height,
        updated-at: block-height
      }
    )
    (ok true)
  )
)

(define-public (remove-from-saved (item-id uint))
  (let
    (
      (item-data (unwrap! (map-get? stored-items { item-id: item-id }) ERR_ITEM_MISSING))
    )
    (asserts! (item-exists item-id) ERR_ITEM_MISSING)
    (asserts! (in-saved-list item-id tx-sender) ERR_LIST_EMPTY)

    (map-delete saved-items-map { owner-principal: tx-sender, item-id: item-id })
    (ok true)
  )
)

(define-read-only (is-item-saved (item-id uint))
  (ok (in-saved-list item-id tx-sender))
)


;; ========================================
;; ITEM UPDATE OPERATIONS
;; ========================================

(define-public (update-item (item-id uint) (new-title (string-ascii 64)) (new-size uint) 
                                  (new-location (string-ascii 32)) (new-description (string-ascii 128)) 
                                  (new-labels (list 10 (string-ascii 32))))
  (let
    (
      (item-data (unwrap! (map-get? stored-items { item-id: item-id }) ERR_ITEM_MISSING))
    )
    (asserts! (item-exists item-id) ERR_ITEM_MISSING)
    (asserts! (is-eq (get owner-principal item-data) tx-sender) ERR_UNAUTHORIZED)
    (asserts! (> (len new-title) u0) ERR_INVALID_STRING)
    (asserts! (< (len new-title) u65) ERR_INVALID_STRING)
    (asserts! (> new-size u0) ERR_VALUE_RANGE)
    (asserts! (< new-size u1000000000) ERR_VALUE_RANGE)
    (asserts! (> (len new-location) u0) ERR_INVALID_PARAMS)
    (asserts! (< (len new-location) u33) ERR_INVALID_PARAMS)
    (asserts! (> (len new-description) u0) ERR_INVALID_STRING)
    (asserts! (< (len new-description) u129) ERR_INVALID_STRING)
    (asserts! (check-all-labels new-labels) ERR_INVALID_STRING)

    (map-set stored-items
      { item-id: item-id }
      (merge item-data { 
        item-title: new-title, 
        size-value: new-size, 
        location-tag: new-location, 
        description-text: new-description, 
        labels: new-labels 
      })
    )
    (ok true)
  )
)

(define-public (delete-item (item-id uint))
  (let
    (
      (item-data (unwrap! (map-get? stored-items { item-id: item-id }) ERR_ITEM_MISSING))
    )
    (asserts! (item-exists item-id) ERR_ITEM_MISSING)
    (asserts! (is-eq (get owner-principal item-data) tx-sender) ERR_UNAUTHORIZED)

    (map-delete stored-items { item-id: item-id })
    (ok true)
  )
)

;; ========================================
;; SECURITY VERIFICATION SYSTEM
;; ========================================

(define-public (verify-operation (item-id uint) (code uint) (operation (string-ascii 32)))
  (let
    (
      (item-data (unwrap! (map-get? stored-items { item-id: item-id }) ERR_ITEM_MISSING))
      (perm-data (unwrap! (map-get? permission-registry { item-id: item-id, allowed-principal: tx-sender }) ERR_FORBIDDEN))
      (hash-value (+ item-id block-height (get size-value item-data)))
    )
    (asserts! (item-exists item-id) ERR_ITEM_MISSING)
    (asserts! (check-permission item-id tx-sender) ERR_FORBIDDEN)
    (asserts! (> (len operation) u0) ERR_INVALID_STRING)
    (asserts! (< (len operation) u33) ERR_INVALID_STRING)
    (asserts! (> code u0) ERR_BAD_AUTH)

    (asserts! (is-eq (mod hash-value u1000) (mod code u1000)) ERR_BAD_AUTH)

    (map-set permission-registry
      { item-id: item-id, allowed-principal: tx-sender }
      (merge perm-data { granted-at: block-height })
    )

    (ok hash-value)
  )
)

(define-public (log-activity (item-id uint) (activity-type (string-ascii 32)) (activity-detail (string-ascii 96)))
  (let
    (
      (item-data (unwrap! (map-get? stored-items { item-id: item-id }) ERR_ITEM_MISSING))
    )
    (asserts! (item-exists item-id) ERR_ITEM_MISSING)
    (asserts! (check-permission item-id tx-sender) ERR_FORBIDDEN)
    (asserts! (> (len activity-type) u0) ERR_INVALID_STRING)
    (asserts! (< (len activity-type) u33) ERR_INVALID_STRING)
    (asserts! (> (len activity-detail) u0) ERR_INVALID_STRING)
    (asserts! (< (len activity-detail) u97) ERR_INVALID_STRING)

    (map-set permission-registry
      { item-id: item-id, allowed-principal: tx-sender }
      { 
        is-allowed: true,
        granted-by: tx-sender,
        granted-at: block-height
      }
    )

    (ok block-height)
  )
)

(define-public (check-integrity (item-id uint))
  (let
    (
      (item-data (unwrap! (map-get? stored-items { item-id: item-id }) ERR_ITEM_MISSING))
      (owner-perm (map-get? permission-registry { item-id: item-id, allowed-principal: (get owner-principal item-data) }))
    )
    (asserts! (item-exists item-id) ERR_ITEM_MISSING)
    (asserts! (is-item-owner item-id tx-sender) ERR_UNAUTHORIZED)

    (asserts! (is-some owner-perm) ERR_FORBIDDEN)
    (asserts! (and (> (len (get item-title item-data)) u0) (< (len (get item-title item-data)) u65)) ERR_INVALID_STRING)
    (asserts! (and (> (get size-value item-data) u0) (< (get size-value item-data) u1000000000)) ERR_VALUE_RANGE)
    (asserts! (and (> (len (get location-tag item-data)) u0) (< (len (get location-tag item-data)) u33)) ERR_INVALID_PARAMS)
    (asserts! (and (> (len (get description-text item-data)) u0) (< (len (get description-text item-data)) u129)) ERR_INVALID_STRING)
    (asserts! (check-all-labels (get labels item-data)) ERR_INVALID_STRING)

    (ok true)
  )
)

(define-public (admin-transfer (item-id uint) (new-owner principal) (reason (string-ascii 64)))
  (let
    (
      (item-data (unwrap! (map-get? stored-items { item-id: item-id }) ERR_ITEM_MISSING))
    )
    (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
    (asserts! (item-exists item-id) ERR_ITEM_MISSING)
    (asserts! (valid-principal new-owner) ERR_BAD_PRINCIPAL)
    (asserts! (> (len reason) u0) ERR_INVALID_STRING)
    (asserts! (< (len reason) u65) ERR_INVALID_STRING)
    (asserts! (not (is-eq new-owner (get owner-principal item-data))) ERR_BAD_AUTH)

    (map-set stored-items
      { item-id: item-id }
      (merge item-data { owner-principal: new-owner })
    )

    (map-set permission-registry
      { item-id: item-id, allowed-principal: new-owner }
      {
        is-allowed: true,
        granted-by: CONTRACT_OWNER,
        granted-at: block-height
      }
    )
    (ok true)
  )
)

(define-public (clear-all-permissions (item-id uint))
  (let
    (
      (item-data (unwrap! (map-get? stored-items { item-id: item-id }) ERR_ITEM_MISSING))
    )
    (asserts! (item-exists item-id) ERR_ITEM_MISSING)
    (asserts! (is-item-owner item-id tx-sender) ERR_UNAUTHORIZED)

    (map-set permission-registry
      { item-id: item-id, allowed-principal: tx-sender }
      { 
        is-allowed: true,
        granted-by: tx-sender,
        granted-at: block-height
      }
    )
    (ok true)
  )
)


