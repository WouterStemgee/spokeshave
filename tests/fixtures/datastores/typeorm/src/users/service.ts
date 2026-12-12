import { User } from "../entity/User";

export function load(source: any) {
  return source.getRepository(User);
}
