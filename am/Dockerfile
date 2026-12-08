# Lab-only derivative of the ForgeOps PingAM image.
# The CDK profile hardcodes com.iplanet.am.cookie.secure=true (it assumes TLS at the ingress).
# This lab serves AM over plain http://am.localtest.me:8080, where browsers drop Secure cookies,
# so login in XUI never completes. AM reads this property only at boot, from file-based config
# baked into the image, so it is patched at build time (a REST change would not survive recreation).
# Never do this in production: serve AM over HTTPS instead.
FROM us-docker.pkg.dev/forgeops-public/images/am:8.0.0
ARG SERVER_DEFAULT=/home/forgerock/cdk/config/services/realm/root/iplanetamplatformservice/1.0/globalconfig/default/com-sun-identity-servers/server-default.json
RUN sed -i 's/"com.iplanet.am.cookie.secure=true"/"com.iplanet.am.cookie.secure=false"/' "$SERVER_DEFAULT" \
 && grep -q '"com.iplanet.am.cookie.secure=false"' "$SERVER_DEFAULT"
