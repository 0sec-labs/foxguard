<%@ page contentType="text/html;charset=UTF-8" %>
<%@ taglib prefix="c" uri="http://java.sun.com/jsp/jstl/core" %>
<%@ taglib prefix="fn" uri="http://java.sun.com/jsp/jstl/functions" %>
<%@ page import="java.sql.*,org.apache.commons.text.StringEscapeUtils" %>
<%-- <%= request.getParameter("commented") %> ${param.commented} --%>
<%
  String name = request.getParameter("name");
  int id = Integer.parseInt(request.getParameter("id"));
  String page_ = "home";
%>
<p><%= StringEscapeUtils.escapeHtml4(request.getParameter("q")) %></p>
<p><%= StringEscapeUtils.escapeHtml4(name) %></p>
<p><%= id %></p>
<p><%= Integer.parseInt(request.getParameter("n")) %></p>
<p><%= page_ %> <%= new java.util.Date() %></p>
<% out.println(org.owasp.encoder.Encode.forHtml(request.getParameter("x"))); %>
<p>${fn:escapeXml(param.msg)}</p>
<c:out value="${param.msg}"/>
<c:out value="${param.safe}" escapeXml="true"/>
<c:out value="<b>static</b>" escapeXml="false"/>
<p>${user.name} ${item.param.x} ${sessionScope.theme}</p>
<c:if test="${param.debug == 'true'}">debug</c:if>
<c:set var="q" value="${param.q}"/>
<%@ include file="header.jspf" %>
<jsp:include page="/modules/home.jsp"/>
<jsp:include page="<%= page_ %>"/>
<c:import url="/fragments/footer.jsp"/>
<c:import url="https://api.example.com/static.json"/>
<% request.getRequestDispatcher("/WEB-INF/views/home.jsp").forward(request, response); %>
<% Runtime.getRuntime().exec("/usr/bin/uptime"); %>
<% Runtime.getRuntime().exec("kill " + Integer.parseInt(request.getParameter("pid"))); %>
<% PreparedStatement ps = conn.prepareStatement("SELECT * FROM t WHERE id = ?"); ps.setString(1, request.getParameter("id")); %>
<% Statement st = conn.createStatement(); st.executeQuery("SELECT 1"); %>
<% st.executeQuery("SELECT * FROM t WHERE id = " + id); %>
