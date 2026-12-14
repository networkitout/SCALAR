"""Realistic ns.conf text shared by the traffic-trace tests.

ESTATE_LON is one node of the London HA pair: a content-switching VIP for portal.example.com, a
Gateway in front of a StoreFront LB VIP, and GSLB for portal.example.com pointing at New York.
ESTATE_NYC is the New York appliance that owns the GSLB site VIP.
"""

ESTATE_LON = r"""#NS14.1 Build 73.46
# Last modified by `save config`, Mon Dec 14 09:12:44 2026
set ns hostName adc-lon-01
add system user ops.admin "fixture-password" -timeout 900
add server web01 10.20.4.11
add server web02 10.20.4.12
add server web03 web03.internal.example.com
add server 10.20.5.20 10.20.5.20
add server sf01 10.20.8.11
add server sf02 10.20.8.12
add serviceGroup sg_app HTTP -maxClient 0 -usip NO
add serviceGroup sg_app_dr HTTP
add serviceGroup sg_storefront SSL
add service svc_static 10.20.5.20 HTTP 80 -gslb NONE
add lb monitor mon_http HTTP-ECV -send "GET /health" -recv OK -interval 10
add lb vserver lb_app HTTP 0.0.0.0 0 -persistenceType COOKIEINSERT -timeout 30 -lbMethod ROUNDROBIN -backupVServer lb_app_dr
add lb vserver lb_app_dr HTTP 0.0.0.0 0
add lb vserver lb_default HTTP 0.0.0.0 0
add lb vserver lb_storefront SSL 203.0.113.30 443 -persistenceType SOURCEIP
add cs vserver cs_portal SSL 203.0.113.10 443 -cltTimeout 180
add cs action act_app -targetLBVserver lb_app
add cs policy pol_app -rule "HTTP.REQ.HOSTNAME.SET_TEXT_MODE(IGNORECASE).EQ(\"portal.example.com\") && HTTP.REQ.URL.PATH.STARTSWITH(\"/app\")" -action act_app
add cs policy pol_api -rule "HTTP.REQ.HEADER(\"X-Api\").EXISTS" -action act_app
add responder action ra_legacy redirect "\"https://portal.example.com/app/\"" -responseStatusCode 302
add responder policy rs_legacy "HTTP.REQ.URL.PATH.STARTSWITH(\"/old\")" ra_legacy
add rewrite action rw_hsts insert_http_header Strict-Transport-Security "\"max-age=31536000\""
add rewrite policy rwp_hsts true rw_hsts
add policy patset ps_paths
bind policy patset ps_paths "/app" -index 1
bind policy patset ps_paths "/portal" -index 2
add ssl certKey wildcard.example.com -cert wildcard.pem -key wildcard.key
add vpn vserver gw_citrix SSL 203.0.113.20 443 -Listenpolicy NONE
add vpn sessionAction sa_storefront -wihome "https://storefront.example.com/Citrix/StoreWeb" -storefronturl "https://storefront.example.com"
add vpn sessionPolicy sp_storefront "HTTP.REQ.HEADER(\"User-Agent\").CONTAINS(\"CitrixReceiver\")" sa_storefront
add authentication vserver aaa_portal SSL 203.0.113.40 443
add gslb site site_lon 203.0.113.250
add gslb service gs_nyc 198.51.100.10 SSL 443 -siteName site_nyc
add gslb vserver gslb_portal SSL -lbMethod ROUNDTRIP
add dns addRec storefront.example.com 203.0.113.30
bind serviceGroup sg_app web01 8080
bind serviceGroup sg_app web02 8080 -state DISABLED
bind serviceGroup sg_app -monitorName mon_http
bind serviceGroup sg_app_dr web03 8080
bind serviceGroup sg_storefront sf01 443
bind serviceGroup sg_storefront sf02 443 -weight 2
bind lb vserver lb_app sg_app
bind lb vserver lb_app_dr sg_app_dr
bind lb vserver lb_default svc_static
bind lb vserver lb_storefront sg_storefront
bind cs vserver cs_portal -policyName pol_app -priority 100
bind cs vserver cs_portal -policyName pol_api -priority 110
bind cs vserver cs_portal -lbvserver lb_default
bind cs vserver cs_portal -policyName rs_legacy -priority 50 -gotoPriorityExpression END -type REQUEST
bind cs vserver cs_portal -policyName rwp_hsts -priority 100 -gotoPriorityExpression NEXT -type RESPONSE
bind vpn vserver gw_citrix -staServer "http://10.20.9.9"
bind vpn vserver gw_citrix -policy sp_storefront -priority 100
bind gslb vserver gslb_portal -serviceName gs_nyc
bind gslb vserver gslb_portal -domainName portal.example.com -TTL 5
bind ssl vserver cs_portal -certkeyName wildcard.example.com -SNICert
bind ssl vserver gw_citrix -certkeyName wildcard.example.com
bind authentication vserver aaa_portal -policy auth_ldap -priority 100
add lb vserver lb_broken "unterminated
"""

ESTATE_NYC = r"""#NS14.1 Build 73.46
set ns hostName adc-nyc-01
add server nyc01 10.40.1.11
add serviceGroup sg_nyc HTTP
add lb vserver lb_portal_nyc SSL 198.51.100.10 443
bind serviceGroup sg_nyc nyc01 8080
bind lb vserver lb_portal_nyc sg_nyc
bind ssl vserver lb_portal_nyc -certkeyName wildcard.example.com
"""
