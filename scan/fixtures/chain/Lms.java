KeyPairGenerator a = KeyPairGenerator.getInstance("LMS", "BCPQC");
KeyPairGenerator b = KeyPairGenerator.getInstance("HSS", "BCPQC");
Signature c = Signature.getInstance("LMS_SHA256_M32_H10", "BCPQC");
