import java.io.InputStream;
import java.io.ObjectInputStream;
import com.acme.sec.ObjectInputFilter;
import static com.acme.sec.Filters.createFilter;

// Every line marked FLAG must be reported by java/no-unsafe-deserialization:
// the filter factory is a project class, not the JDK's.
class Streams {
    Object qualifiedCustom(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter("com.acme.*;!*"));
        return ois.readObject(); // FLAG
    }

    Object aliasOfCustom(InputStream in) throws Exception {
        ObjectInputFilter only = ObjectInputFilter.Config.createFilter("com.acme.*;!*");
        ObjectInputStream ois = new ObjectInputStream(in);
        ois.setObjectInputFilter(only);
        return ois.readObject(); // FLAG
    }

    Object staticImportOfCustom(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        ois.setObjectInputFilter(createFilter("com.acme.*;!*"));
        return ois.readObject(); // FLAG
    }
}
