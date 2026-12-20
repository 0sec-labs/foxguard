<%@ page contentType="text/html;charset=UTF-8" isELIgnored="false" %>
<%@ taglib prefix="c" uri="http://java.sun.com/jsp/jstl/core" %>
<%@ page import="java.sql.*" %>
<%
  String name = request.getParameter("name");
  String greeting = "Hello " + name;
  String id = request.getParameter("id");
  String cmd = request.getParameter("cmd");
%>
<p><%= request.getParameter("q") %></p>
<p><%= greeting %></p>
<% out.println(request.getHeader("Referer")); %>
<p>${param.msg}</p>
<a href="/s?q=${param['q']}">search</a>
<p>${pageContext.request.queryString}</p>
<c:out value="${param.raw}" escapeXml="false"/>
<%@ include file="<%= request.getParameter("inc") %>" %>
<jsp:include page="/modules/<%= request.getParameter("m") %>.jsp"/>
<jsp:forward page="${param.next}"/>
<c:import url="${param.feed}"/>
<% request.getRequestDispatcher(request.getParameter("view")).include(request, response); %>
<% Runtime.getRuntime().exec(cmd); %>
<% new ProcessBuilder("sh", "-c", "ping " + request.getParameter("host")).start(); %>
<% Statement st = conn.createStatement(); ResultSet rs = st.executeQuery("SELECT * FROM users WHERE id = " + id); %>
<% PreparedStatement ps = conn.prepareStatement("SELECT * FROM t WHERE n = '" + request.getParameter("n") + "'"); %>
