Corvard Forensics: external evidence folder (default, empty)

To analyse large evidence where it is (for example disk images on an external
drive), point Corvard at that folder instead of this one. Create a file named .env
next to docker-compose.yml containing, for example:

    CORVARD_EXTERNAL_EVIDENCE=E:/Corvard-Collections

then open Corvard.exe again. The folder is mounted read-only. Files in it appear in
the evidence inbox marked "External" and are hashed, sealed and analysed in place,
never copied. If the drive is not connected when Corvard starts, Corvard uses this
empty folder instead and tells you.
