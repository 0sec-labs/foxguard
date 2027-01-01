package app;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class Page {
    // UNSAFE TWIN: app/Encode.java (not in a change-limited scan) is a same-package project class.
    void write(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.getWriter().println(Encode.forHtml(request.getParameter("a"))); // FLAG
    }
}
