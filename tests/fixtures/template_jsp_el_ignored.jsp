<%@ page contentType="text/html" isELIgnored="true" %>
<%-- EL is disabled for this page, so ${param.x} is literal text, not output. --%>
<p>${param.x}</p>
<p>${pageContext.request.queryString}</p>
