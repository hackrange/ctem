// Integrations page: segmentation and SIEM. Loaded before the page script, which spreads SECURITY_VENDOR_FIELDS
// into VENDOR_FIELDS. Passwords and tokens are stored encrypted and never shown again.
const SECURITY_VENDOR_FIELDS = {
  // ── Segmentation ──────────────────────────────────────────────────────────
  guardicore: [
    {key:'base_url',   label:'Management URL',  type:'text',     placeholder:'https://guardicore.acme.example.com', required:true},
    {key:'refresh_token', label:'Refresh token (recommended: does not expire with the password)', type:'password', placeholder:'From gc-mgmtctl issue_refresh_token', required:false},
    {key:'username',   label:'Username (needed without a refresh token)', type:'text', placeholder:'A read-only user', required:false},
    {key:'password',   label:'Password (needed without a refresh token)', type:'password', placeholder:'', required:false},
  ],
  // ── SIEM / Logging ────────────────────────────────────────────────────────
  splunk: [
    {key:'base_url',   label:'REST API URL',    type:'text',     placeholder:'https://splunk.acme.example.com:8089', required:true},
    {key:'ssl_mode',   label:'SSL Mode',        type:'select',   required:false,
      options:['https','https_no_verify','http'],
      optionLabels:{'https':'HTTPS (verify cert)','https_no_verify':'HTTPS (skip verify -- self-signed)','http':'HTTP (no SSL)'}},
    {key:'username',   label:'Username',        type:'text',     placeholder:'admin', required:true},
    {key:'password',   label:'Password',        type:'password', placeholder:'', required:true},
    {key:'hec_token',  label:'HEC Token',       type:'password', placeholder:'Optional -- for push/ingestion', required:false},
    {key:'hec_url',    label:'HEC URL for CTEM alerts (blank = off; must be reachable from CTEM, e.g. Splunk Cloud)', type:'text', placeholder:'https://http-inputs-acme.splunkcloud.com', required:false},
    {key:'lookback_minutes', label:'Lookback Window (minutes)', type:'number', placeholder:'5', required:false},
    {key:'max_events',       label:'Max Events per Sync',       type:'number', placeholder:'500', required:false},
    {key:'notable_query', label:'SPL Query', type:'text',
      placeholder:'index=wineventlog OR index=crowdstrike | table _time, host, source, _raw', required:false},
  ],
};
