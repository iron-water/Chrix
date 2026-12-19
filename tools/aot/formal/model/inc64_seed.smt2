(set-logic QF_BV)
(declare-fun x () (_ BitVec 64))
(declare-fun cf0 () (_ BitVec 1))
(define-fun yg () (_ BitVec 64) (bvadd x (_ bv1 64)))
(define-fun yh () (_ BitVec 64) (bvadd x (_ bv1 64)))
(define-fun guest_cf () (_ BitVec 1) cf0)
(define-fun host_cf () (_ BitVec 1) cf0)
(define-fun guest_zf () Bool (= yg (_ bv0 64)))
(define-fun host_zf () Bool (= yh (_ bv0 64)))
(define-fun guest_sf () Bool
  (= ((_ extract 63 63) yg) (_ bv1 1)))
(define-fun host_sf () Bool
  (= ((_ extract 63 63) yh) (_ bv1 1)))
(define-fun guest_of () Bool
  (and (= ((_ extract 63 63) x) (_ bv0 1))
       (= ((_ extract 63 63) yg) (_ bv1 1))))
(define-fun host_of () Bool
  (and (= ((_ extract 63 63) x) (_ bv0 1))
       (= ((_ extract 63 63) yh) (_ bv1 1))))
(define-fun guest_af () Bool
  (bvult (_ bv15 64)
         (bvadd (bvand x (_ bv15 64)) (_ bv1 64))))
(define-fun host_af () Bool
  (= ((_ extract 4 4)
      (bvadd (bvand x (_ bv15 64)) (_ bv1 64)))
     (_ bv1 1)))
(assert
  (or (not (= guest_cf host_cf))
      (not (= guest_zf host_zf))
      (not (= guest_sf host_sf))
      (not (= guest_of host_of))
      (not (= guest_af host_af))))
(check-sat)
