package app;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.owasp.encoder.Encode;

public class Page {
    // SAFE TWIN: the real library by import, and no project file declares Encode (Other.java only
    // holds an unrelated unicode escape in a string).
    void realLibrary(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.getWriter().println(Encode.forHtml(request.getParameter("a")));
    }
}
