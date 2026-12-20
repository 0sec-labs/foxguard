package app;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class Page {
    // UNSAFE TWINS: each encoder name is declared in com/acme/Hid*.java with a Java unicode
    // escape in the class name or keyword (translated before lexing, JLS 3.3), in a file the
    // indexer cannot read (invalid UTF-8) or cannot parse into the right name.
    void escapedName(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.getWriter().println(Encode.forHtml(request.getParameter("a"))); // FLAG
    }

    void escapedKeyword(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.getWriter().println(HtmlUtils.htmlEscape(request.getParameter("a"))); // FLAG
    }

    void escapedKeywordRepeatedU(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.getWriter().println(StringEscapeUtils.escapeHtml4(request.getParameter("a"))); // FLAG
    }

    void escapedNameInParsedFile(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.getWriter().println(HtmlEscape.escapeHtml4(request.getParameter("a"))); // FLAG
    }
}
