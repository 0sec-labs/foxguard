<#ftl output_format="plainText">
<h1>${Request.title?html}</h1>
<p>${"static"}</p>
<p>${user.name}</p>
<#outputformat "HTML">
<p>${Request.escaped}</p>
</#outputformat>
<#autoesc>
<p>${Request.escaped2}</p>
</#autoesc>
