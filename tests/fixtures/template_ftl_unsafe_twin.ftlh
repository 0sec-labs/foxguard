<#-- Look-alike mitigations that do not cover the sink; each must still fire. -->
<html>
<body>
<p>${Request.a?html + Request.b?no_esc}</p>
<p>${"<b>${Request.name}</b>"?no_esc}</p>
<#noautoesc>
  <div>${Request.a?html + Request.b}</div>
</#noautoesc>
<#assign x = "${Request.snippet}"?interpret>
<#assign y = "freemarker.template.utility.${Request.cls}"?new()>
<#include "${Request.dir}/header.ftl" parse=false>
</body>
</html>
