// A fixture: a valid module that imports a package nobody installed.
import { verify } from "not-installed-anywhere";

console.log(await verify("token"));
