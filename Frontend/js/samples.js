/**
 * Built-in noisy text & CSV sample datasets for 1-click loading and testing.
 * Includes recurring entities (for Pseudonymization verification),
 * valid Luhn cards, and non-Luhn 16-digit false-positive traps.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.PiiSamples = factory();
  }
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const SAMPLES = {
    incident_log: {
      id: 'incident_log',
      name: 'Support & Incident Log (.txt)',
      fileName: 'support_incident_log.txt',
      content: [
        '[2026-11-27 09:14:22] INFO  auth-gateway: Login attempt for arjun.sharma@fintech-corp.in from IP 192.168.14.88',
        '[2026-11-27 09:14:25] WARN  kyc-service: PAN verification pending for ABCDE1234F (Phone: +91 98765 43210)',
        '[2026-11-27 09:15:01] INFO  kyc-service: Aadhaar uploaded: 4829 6153 7042 | Backup mobile: 9876543210',
        '[2026-11-27 09:16:10] INFO  billing-api: Card charged 4532-0155-7890-1230 for user arjun.sharma@fintech-corp.in',
        '[2026-11-27 09:16:12] DEBUG billing-api: Internal Order Ref #4532-0155-7890-1234 (non-Luhn 16-digit tracking ID, must NOT redact)',
        '[2026-11-27 09:17:44] ERROR payment-worker: Timeout connecting to node 10.24.198.5; fallback node 172.16.0.12 (build v2.14.0.1)',
        '[2026-11-27 09:18:03] INFO  support-desk: Escalated ticket by priya.nair@cloudops.org | US Hotline: (415) 890-4312',
        '[2026-11-27 09:18:45] INFO  billing-api: Secondary card 5412 7512 3412 3452 linked to priya.nair@cloudops.org (PAN: BNZPM9812K)',
        '[2026-11-27 09:19:12] WARN  audit-trail: Batch Ref 9876543210987654 failed Luhn check -> ignored; IP 192.168.14.88 rate-limited',
        '[2026-11-27 09:20:00] INFO  kyc-service: Re-verified Aadhaar 4829-6153-7042 and PAN ABCDE1234F for arjun.sharma@fintech-corp.in',
      ].join('\n'),
    },
    clinical_note: {
      id: 'clinical_note',
      name: 'Clinical Intake Note (.txt)',
      fileName: 'clinical_intake_note.txt',
      content: [
        'PATIENT INTAKE SUMMARY - CONFIDENTIAL',
        'Patient Name: Rohan Deshmukh | Email: rohan.deshmukh@medmail.org',
        'Contact Phone: +91-9123456789 | Emergency Contact: (650) 555-0148',
        'Government IDs: Aadhaar 7391 2048 5612 | PAN: CKLPD4421R',
        'Insurance / Billing Card: 4532 0155 7890 1230',
        'Hospital EHR Terminal IP: 10.104.22.19 | Portal Login Email: rohan.deshmukh@medmail.org',
        'Lab Sample Barcode (16-digit non-Luhn): 8812-4490-1123-9901',
        'Notes: Patient requested discharge summary be sent to rohan.deshmukh@medmail.org and verified +91-9123456789.',
      ].join('\n'),
    },
    customer_csv: {
      id: 'customer_csv',
      name: 'Customer Export (.csv)',
      fileName: 'customer_export.csv',
      content: [
        'record_id,customer_email,phone,pan,aadhaar,card_or_ref,client_ip',
        '101,meera.iyer@retailhub.in,+91 99887 76655,AFZPK7190K,5612-8934-1029,4532-0155-7890-1230,203.0.113.45',
        '102,dev.kapoor@retailhub.in,9811223344,BGLPK3321M,6492 1038 7741,5412 7512 3412 3452,198.51.100.22',
        '103,meera.iyer@retailhub.in,+91 99887 76655,AFZPK7190K,561289341029,4532-0155-7890-1234,203.0.113.45',
        '104,alex.chen@globalpay.com,+1-212-555-0184,DPTPA5502Q,8102-3349-6510,4111-1111-1111-1111,172.16.254.1',
      ].join('\n'),
    },
  };

  return {
    SAMPLES,
    DEFAULT_SAMPLE_ID: 'incident_log',
  };
});

