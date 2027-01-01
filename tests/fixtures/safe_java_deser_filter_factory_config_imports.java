import java.io.InputStream;
import java.io.ObjectInputStream;
import java.io.ObjectInputFilter.Config;
import static java.io.ObjectInputFilter.Config.createFilter;

// The filter factory is the JDK's: no finding.
class Streams {
    Object viaConfig(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        ois.setObjectInputFilter(Config.createFilter("com.acme.*;!*"));
        return ois.readObject();
    }

    Object viaStaticImport(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        ois.setObjectInputFilter(createFilter("com.acme.*;!*"));
        return ois.readObject();
    }
}
