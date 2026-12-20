<#-- FreeMarker sinks; every sink line must produce exactly one finding. -->
<html>
<body>
<p>${Request.bio?no_esc}</p>
<p>${user.comment?no_esc}</p>
<#noautoesc>
  <div>${Request.banner}</div>
  <div>${page.header}</div>
</#noautoesc>
<#assign tpl = Request.snippet?interpret>
<#assign data = "${Request.expr}"?eval>
<#assign exec = "freemarker.template.utility.Execute"?new()>
<#assign ctor = 'freemarker.template.utility.ObjectConstructor'?new()>
<#assign cls = Request.className?new()>
<#include "${Request.page}.ftl">
<#import Request.lib as lib>
</body>
</html>
