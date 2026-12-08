// Everything the web app uses from age-encryption (typage), exposed as the
// global `age`. Only what's listed here ends up in the bundle.
export {
  Encrypter,
  Decrypter,
  generateHybridIdentity,
  identityToRecipient,
  armor,
} from "age-encryption";
