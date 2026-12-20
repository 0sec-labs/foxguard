<#-- Same constructs in their safe forms; nothing here may produce a finding. -->
<html>
<body>
<p>${Request.bio}</p>
<p>${"<b>static</b>"?no_esc}</p>
<p>${Request.bio?html?no_esc}</p>
<#noautoesc>
  <div>${"<hr>"}</div>
  <div>${Request.banner?esc}</div>
</#noautoesc>
<#assign cfg = "{'a': 1}"?eval>
<#assign tpl = "<#if x>y</#if>"?interpret>
<#assign helper = "com.acme.Helper"?new()>
<#include "header.ftl">
<#include "${theme}/footer.ftl">
<#import "/lib/common.ftl" as common>
<#-- ${Request.commented?no_esc} and "freemarker.template.utility.Execute"?new() in a comment -->
</body>
</html>
