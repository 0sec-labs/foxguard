import javax.el.ELContext;
import javax.el.ExpressionFactory;
import javax.servlet.http.HttpServletRequest;
import org.springframework.expression.Expression;
import org.springframework.expression.ExpressionParser;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.expression.spel.support.StandardEvaluationContext;
import org.springframework.web.bind.annotation.RequestParam;

class ExpressionLanguageVulnerable {
    // SpEL, evaluated against the default (full) context.
    Object spelDefaultContext(HttpServletRequest request) {
        ExpressionParser parser = new SpelExpressionParser();
        Expression exp = parser.parseExpression(request.getParameter("expr"));
        return exp.getValue();
    }

    // SpEL, Spring MVC parameter, StandardEvaluationContext.
    Object spelStandardContext(@RequestParam String filter) {
        Expression exp = new SpelExpressionParser().parseExpression(filter);
        StandardEvaluationContext ctx = new StandardEvaluationContext();
        return exp.getValue(ctx);
    }

    // SpEL, expression built by concatenation.
    Object spelConcatenated(HttpServletRequest request, ExpressionParser parser) {
        String name = request.getParameter("name");
        return parser.parseExpression("#root." + name).getValue();
    }

    // OGNL.
    Object ognl(HttpServletRequest request, java.util.Map context, Object root) throws Exception {
        String expr = request.getParameter("ognl");
        return ognl.Ognl.getValue(expr, context, root);
    }

    // MVEL.
    Object mvel(HttpServletRequest req) {
        return org.mvel2.MVEL.eval(req.getParameter("script"), new java.util.HashMap<String, Object>());
    }

    // javax.el, the expression is the second argument.
    Object javaxEl(HttpServletRequest request, ELContext elContext) {
        ExpressionFactory factory = ExpressionFactory.newInstance();
        String template = "${" + request.getParameter("el") + "}";
        return factory.createValueExpression(elContext, template, Object.class).getValue(elContext);
    }
}
