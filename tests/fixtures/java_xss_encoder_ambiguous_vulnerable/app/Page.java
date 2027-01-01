package app;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import com.acme.a.*;
import com.acme.b.*;

public class Page {
    // UNSAFE TWIN: both wildcard-imported packages hold a project class Encode, so the name is
    // ambiguous and not the library.
    void ambiguousWildcards(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.getWriter().println(Encode.forHtml(request.getParameter("a"))); // FLAG
    }
}
