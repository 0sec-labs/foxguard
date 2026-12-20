use crate::engine::parser::parse_file;
use crate::rules::java::NoXxe;
use crate::rules::{FileContext, Rule};
use crate::Language;

fn run(src: &str) -> Vec<crate::Finding> {
    let tree = parse_file(src, Language::Java).expect("Java fixture should parse");
    NoXxe.check_with_context(src, &tree, &FileContext::default())
}

fn xxe_lines(src: &str) -> Vec<usize> {
    run(src).iter().map(|f| f.line).collect()
}

#[test]
fn xxe_hardening_before_creation_does_not_count_for_a_local() {
    let src = r#"class C { void f(DocumentBuilderFactory dbf) throws Exception {
            dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            dbf = DocumentBuilderFactory.newInstance();
        } }"#;
    assert_eq!(xxe_lines(src), vec![3]);
}

#[test]
fn xxe_flags_each_unhardened_factory_even_when_another_is_hardened() {
    let src = r#"class C { void f() throws Exception {
            DocumentBuilderFactory safe = DocumentBuilderFactory.newInstance();
            safe.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
            dbf.setProperty("unrelated", "x");
        } }"#;
    assert_eq!(xxe_lines(src), vec![4]);
}

#[test]
fn xxe_partial_hardening_still_flags() {
    // batik/OpenRefine style: only one entity feature, or only the StAX
    // external-entity switch, or secure-processing alone.
    let src = r#"class C { void f() throws Exception {
            SAXParserFactory a = SAXParserFactory.newInstance();
            a.setFeature("http://xml.org/sax/features/external-general-entities", false);
            XMLInputFactory b = XMLInputFactory.newInstance();
            b.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, false);
            DocumentBuilderFactory c = DocumentBuilderFactory.newInstance();
            c.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            XMLInputFactory d = XMLInputFactory.newFactory();
        } }"#;
    assert_eq!(xxe_lines(src), vec![2, 4, 6, 8]);
}

#[test]
fn xxe_fully_hardened_factories_are_quiet() {
    let src = r#"class C { void f() throws Exception {
            DocumentBuilderFactory a = DocumentBuilderFactory.newInstance();
            a.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            XMLInputFactory b = XMLInputFactory.newInstance();
            b.setProperty(XMLInputFactory.SUPPORT_DTD, false);
            TransformerFactory c = TransformerFactory.newInstance();
            c.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
            SAXParserFactory d = SAXParserFactory.newInstance();
            d.setFeature("http://xml.org/sax/features/external-general-entities", false);
            d.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            SAXReader r = new SAXReader();
            r.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        } }"#;
    assert!(xxe_lines(src).is_empty(), "{:?}", xxe_lines(src));
}

#[test]
fn xxe_hardening_in_a_branch_or_helper_does_not_count() {
    let src = r#"class C {
            void a(boolean strict) throws Exception {
                DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
                if (strict) { f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true); }
            }
            void b() throws Exception {
                DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
                configure(f);
            }
            Object c() throws Exception {
                return DocumentBuilderFactory.newInstance().newDocumentBuilder();
            }
        }"#;
    assert_eq!(xxe_lines(src), vec![3, 7, 11]);
}

#[test]
fn xxe_flags_reader_and_transform_spellings() {
    let src = r#"class C { void f() throws Exception {
            XMLReader r = XMLReaderFactory.createXMLReader();
            SAXReader s = new SAXReader();
            SchemaFactory sf = SchemaFactory.newInstance(XMLConstants.W3C_XML_SCHEMA_NS_URI);
            TransformerFactory tf = TransformerFactory.newInstance();
            tf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            SAXBuilder b = new SAXBuilder();
            b.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        } }"#;
    assert_eq!(xxe_lines(src), vec![2, 3, 4, 5]);
}

#[test]
fn xxe_field_hardened_in_constructor_is_quiet() {
    let src = r#"class C {
            private final XMLInputFactory ok = XMLInputFactory.newInstance();
            private final XMLInputFactory bad = XMLInputFactory.newInstance();
            C() { ok.setProperty(XMLInputFactory.SUPPORT_DTD, false); }
        }"#;
    assert_eq!(xxe_lines(src), vec![3]);
}
