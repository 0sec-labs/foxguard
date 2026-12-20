import javax.servlet.http.HttpServletRequest;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.constructor.SafeConstructor;
import java.util.Properties;

class YamlSafe {
    Object inlineLoad(HttpServletRequest request) {
        return new Yaml(new SafeConstructor(new LoaderOptions())).load(request.getParameter("d"));
    }

    Object inlineLoadAs(HttpServletRequest request) {
        return new Yaml(new SafeConstructor(new LoaderOptions())).loadAs(request.getParameter("d"), Object.class);
    }

    Object localLoadAs(HttpServletRequest request) {
        Yaml yaml = new Yaml(new SafeConstructor(new LoaderOptions()));
        return yaml.loadAs(request.getParameter("d"), Object.class);
    }

    void notYaml(HttpServletRequest request, Properties props, ConfigLoader loader) throws Exception {
        props.load(new java.io.StringReader(request.getParameter("p")));
        loader.loadAs(request.getParameter("p"), Object.class);
    }
}
