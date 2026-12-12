import { PhotoAlbum } from "../entity/PhotoAlbum";
import { User } from "../entity/User";

export function albums(source: any) {
  return [source.getRepository(PhotoAlbum), source.getRepository(User)];
}
