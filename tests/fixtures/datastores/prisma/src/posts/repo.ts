export async function add(prisma: any, db: any) {
  await prisma.post.create({ data: {} });
  return db.user.count();
}
