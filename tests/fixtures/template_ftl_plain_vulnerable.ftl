<#ftl output_format="plainText">
<h1>${Request.title}</h1>
<p>${RequestParameters.q}</p>
<#outputformat "HTML">
<p>${Request.escaped}</p>
</#outputformat>
<#outputformat "plainText">
<p>${param.name}</p>
</#outputformat>
