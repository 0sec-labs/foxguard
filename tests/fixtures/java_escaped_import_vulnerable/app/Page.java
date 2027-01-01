package app;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
// the escape ends this comment: \u000a import com.acme.Encode;

public class Page {
    // UNSAFE TWIN: the import after the escaped line break is live Java, but the parse tree reads it as comment text.
    void write(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.getWriter().println(Encode.forHtml(request.getParameter("a"))); // FLAG
    }
}
