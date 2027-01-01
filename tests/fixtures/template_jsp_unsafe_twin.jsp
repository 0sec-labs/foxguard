<%@ page contentType="text/html;charset=UTF-8" isELIgnored="false" %>
<%@ taglib prefix="c" uri="http://java.sun.com/jsp/jstl/core" %>
<%@ taglib prefix="fn" uri="http://java.sun.com/jsp/jstl/functions" %>
<%-- Look-alike mitigations that do not cover the sink; each must still fire. --%>
<p><%= StringEscapeUtils.escapeHtml4(a) + request.getParameter("b") %></p>
<p><%= "id=" + Integer.parseInt(request.getParameter("id")) + request.getParameter("tail") %></p>
<p>${fn:escapeXml(param.a)}${param.b}</p>
<c:out value="${param.raw}" escapeXml="${false}"/>
<% Runtime.getRuntime().exec("kill " + Integer.parseInt(request.getParameter("pid")) + request.getParameter("opts")); %>
<% st.executeQuery("SELECT * FROM t WHERE n = '" + StringEscapeUtils.escapeHtml4(request.getParameter("n")) + "'"); %>
<c:import url="/proxy/${param.target}"/>
<jsp:include page="${fn:escapeXml(param.p)}"/>
