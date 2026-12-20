import java.io.InputStream;
import javax.xml.bind.JAXBContext;
import javax.xml.bind.Unmarshaller;
import javax.xml.stream.XMLInputFactory;
import javax.xml.stream.XMLStreamReader;

// Nothing in this file may be reported by java/xxe-jaxb-unmarshal: the source
// is a node or an XMLStreamReader the caller built, not a raw stream.
class JaxbSafe {
    Object fromHardenedReader(InputStream in) throws Exception {
        XMLInputFactory f = XMLInputFactory.newInstance();
        f.setProperty(XMLInputFactory.SUPPORT_DTD, false);
        XMLStreamReader reader = f.createXMLStreamReader(in);
        Unmarshaller u = JAXBContext.newInstance(Object.class).createUnmarshaller();
        return u.unmarshal(reader);
    }

    Object fromNode(org.w3c.dom.Node node) throws Exception {
        return JAXBContext.newInstance(Object.class).createUnmarshaller().unmarshal(node);
    }
}
