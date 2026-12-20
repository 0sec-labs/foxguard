import javax.servlet.http.HttpServletRequest;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.Constructor;

class YamlVulnerable {
    Object load(HttpServletRequest request) {
        return new Yaml().load(request.getParameter("d"));
    }

    Object loadAs(HttpServletRequest request) {
        return new Yaml().loadAs(request.getParameter("d"), Object.class);
    }

    // UNSAFE TWIN: a Yaml built with a non-safe constructor still instantiates arbitrary types.
    Object unsafeConstructor(HttpServletRequest request) {
        return new Yaml(new Constructor(Object.class)).loadAs(request.getParameter("d"), Object.class);
    }

    Object localInstance(HttpServletRequest request) {
        Yaml yaml = new Yaml();
        return yaml.loadAs(request.getParameter("d"), Object.class);
    }
}
